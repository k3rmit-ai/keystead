<?php

declare(strict_types=1);

namespace Keystead\Tests\Integration\Security;

use Doctrine\DBAL\Connection;
use Doctrine\ORM\EntityManagerInterface;
use Keystead\Audit\Actor;
use Keystead\Audit\AuditTrail;
use Keystead\Crypto\RootKey\RootKeyFile;
use Keystead\Crypto\RootKey\RootKeyProvider;
use Keystead\Crypto\SymmetricKey;
use Keystead\Identity\Account\TenantUser;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\TenantPrefix;
use Keystead\Tenancy\TenantRepository;
use Keystead\Tests\Fixtures\Tenancy\SecretStore;
use Keystead\Tests\Support\AccountFixtures;
use Keystead\Vault\Domain\ItemMetadata;
use Keystead\Vault\Domain\ItemType;
use Keystead\Vault\Domain\SecretFields;
use Keystead\Vault\Vault;
use PHPUnit\Framework\Attributes\CoversNothing;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Bundle\FrameworkBundle\Console\Application;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;
use Symfony\Component\Console\Tester\CommandTester;

/**
 * Runs the operations that handle secrets (tenant creation, encryption,
 * key rotation, root key rewrap) and then searches every database table,
 * the audit chains and the log files for the secrets: a marker stored as
 * plaintext and the root key itself. Neither may appear anywhere.
 */
#[CoversNothing]
#[Group('database')]
final class NoSecretsAtRestTest extends KernelTestCase
{
    private const string MARKER = 'KS-SECRET-MARKER-9f2c41d7e8';

    private string $prefix;
    private string $originalRootFile;

    protected function setUp(): void
    {
        self::bootKernel();
        $this->prefix = 'NSR'.strtoupper(bin2hex(random_bytes(3)));
        $this->originalRootFile = (string) file_get_contents($this->rootKeys()->path());
    }

    protected function tearDown(): void
    {
        file_put_contents($this->rootKeys()->path(), $this->originalRootFile);
        chmod($this->rootKeys()->path(), 0o600);
        $this->rootKeys()->reset();
        self::getContainer()->get(SecretStore::class)->dropTable();
        self::getContainer()->get(Connection::class)->delete('tenants', ['prefix' => $this->prefix]);
        parent::tearDown();
    }

    public function testSecretsAppearNowhere(): void
    {
        $container = self::getContainer();
        $store = $container->get(SecretStore::class);
        $store->createTable();
        $logStart = $this->logSizes();

        $this->console('keystead:tenant:create', ['prefix' => $this->prefix, 'name' => 'No secrets']);
        $tenant = $container->get(TenantRepository::class)->findByPrefix(TenantPrefix::fromString($this->prefix));
        self::assertNotNull($tenant);
        $container->get(TenantContext::class)->runAs($tenant->id(), static function () use ($store): void {
            $store->store('marker', self::MARKER);
            self::assertSame(self::MARKER, $store->read('marker'));
        });
        $this->console('keystead:key:rotate', ['prefix' => $this->prefix]);
        // Root key rotation with a second key, then back.
        $rootLines = $this->originalRootFile."\n".RootKeyFile::line(SymmetricKey::generate())."\n";
        $this->writeRoot($rootLines);
        $this->console('keystead:key:rewrap');
        $this->console('keystead:audit:verify');
        $container->get(TenantContext::class)->runAs($tenant->id(), static fn () => self::assertSame(self::MARKER, $store->read('marker')));

        // Accounts: password, TOTP secret and recovery codes.
        $password = self::MARKER.'-password';
        $tester = new CommandTester(new Application(self::$kernel ?? self::bootKernel())->find('keystead:account:create'));
        $tester->setInputs([$password]);
        self::assertSame(0, $tester->execute(['login' => $this->prefix.'\\scanner', '--password-stdin' => true]), $tester->getDisplay());
        $user = $container->get(TenantContext::class)->runAs($tenant->id(), static fn () => $container->get(EntityManagerInterface::class)->getRepository(TenantUser::class)->findOneBy(['usernameCanonical' => 'scanner']));
        self::assertInstanceOf(TenantUser::class, $user);
        [$totpSecret, $recoveryCodes] = new AccountFixtures($container)->enableTotp($user, $tenant);

        // Vault: an item secret, revealed once (audited without the value).
        $vault = $container->get(Vault::class);
        $container->get(TenantContext::class)->runAs($tenant->id(), static function () use ($vault, $user, $container): void {
            $em = $container->get(EntityManagerInterface::class);
            $scanner = $em->find(TenantUser::class, $user->id());
            self::assertInstanceOf(TenantUser::class, $scanner);
            $item = $vault->createItem($vault->personalRoot($scanner), ItemType::Login, new ItemMetadata('Scan item'), new SecretFields(['password' => self::MARKER.'-vault']), $scanner);
            self::assertSame(self::MARKER.'-vault', $vault->reveal($item, $scanner)->get('password'));
        });

        $needles = [self::MARKER => 'plaintext marker', bin2hex(self::MARKER) => 'plaintext marker (hex)', $totpSecret => 'TOTP secret'];
        foreach ($recoveryCodes as $code) {
            $needles[$code] = 'recovery code';
            $needles[str_replace('-', '', $code)] = 'recovery code';
        }
        foreach (explode("\n", $rootLines) as $line) {
            if (str_starts_with($line, RootKeyFile::PREFIX)) {
                $base64 = substr($line, \strlen(RootKeyFile::PREFIX));
                $needles[$base64] = 'root key (base64)';
                $needles[bin2hex((string) base64_decode($base64, true))] = 'root key (hex)';
            }
        }

        // Counter-check: the scan does see what is written (audit table, ciphertext table).
        $container->get(TenantContext::class)->runAs($tenant->id(), static fn () => $container->get(AuditTrail::class)->recordTenantEvent('test.canary', Actor::system('test'), ['canary' => 'KS-CANARY-31b7']));
        $haystacks = $this->allTableContents() + $this->newLogContents($logStart);
        self::assertStringContainsString('KS-CANARY-31b7', $haystacks['table audit_events'] ?? '');
        self::assertStringContainsString('marker', $haystacks['table '.SecretStore::TABLE] ?? '');
        foreach ($haystacks as $where => $contents) {
            foreach ($needles as $needle => $what) {
                self::assertStringNotContainsString($needle, $contents, \sprintf('%s found in %s', $what, $where));
            }
        }
    }

    /**
     * @return array<string, string> table => all rows as text
     */
    private function allTableContents(): array
    {
        $connection = self::getContainer()->get(Connection::class);
        $contents = [];
        foreach ($connection->createSchemaManager()->introspectTableNames() as $name) {
            $table = $name->getUnqualifiedName()->getValue();
            $rows = $connection->fetchAllAssociative('SELECT * FROM '.$name->toSQL($connection->getDatabasePlatform()));
            $contents['table '.$table] = json_encode($rows, \JSON_INVALID_UTF8_SUBSTITUTE | \JSON_THROW_ON_ERROR).serialize($rows);
        }

        return $contents;
    }

    /**
     * @return array<string, int>
     */
    private function logSizes(): array
    {
        $sizes = [];
        foreach ($this->logFiles() as $file) {
            $sizes[$file] = (int) filesize($file);
        }

        return $sizes;
    }

    /**
     * @param array<string, int> $start
     *
     * @return array<string, string>
     */
    private function newLogContents(array $start): array
    {
        $contents = [];
        foreach ($this->logFiles() as $file) {
            $contents['log '.basename($file)] = (string) file_get_contents($file, false, null, $start[$file] ?? 0);
        }

        return $contents;
    }

    /**
     * @param array<string, string> $input
     */
    private function console(string $command, array $input = []): void
    {
        $tester = new CommandTester(new Application(self::$kernel ?? self::bootKernel())->find($command));
        self::assertSame(0, $tester->execute($input), $command.': '.$tester->getDisplay());
        self::assertStringNotContainsString(self::MARKER, $tester->getDisplay());
        self::assertStringNotContainsString(substr($this->originalRootFile, (int) strpos($this->originalRootFile, RootKeyFile::PREFIX) + 11, 20), $tester->getDisplay());
    }

    /**
     * @return list<string>
     */
    private function logFiles(): array
    {
        $files = glob(\dirname(__DIR__, 3).'/var/log/*.log');

        return false === $files ? [] : $files;
    }

    private function writeRoot(string $contents): void
    {
        file_put_contents($this->rootKeys()->path(), $contents);
        chmod($this->rootKeys()->path(), 0o600);
        $this->rootKeys()->reset();
    }

    private function rootKeys(): RootKeyProvider
    {
        return self::getContainer()->get(RootKeyProvider::class);
    }
}
