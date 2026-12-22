<?php

declare(strict_types=1);

namespace Keystead\Tests\Functional\Directory;

use Doctrine\DBAL\Connection;
use Doctrine\ORM\EntityManagerInterface;
use Keystead\Directory\Command\DirectoryConfigureCommand;
use Keystead\Directory\Command\DirectoryTestCommand;
use Keystead\Directory\DirectoryConnections;
use Keystead\Identity\Account\AccountOrigin;
use Keystead\Identity\Account\TenantRole;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Directory\DirectoryAccounts;
use Keystead\Identity\Security\TenantLoginAuthenticator;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tests\Support\AccountFixtures;
use Keystead\Tests\Support\TestDirectories;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Bundle\FrameworkBundle\Console\Application;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;

#[CoversClass(TenantLoginAuthenticator::class)]
#[CoversClass(DirectoryAccounts::class)]
#[CoversClass(DirectoryConnections::class)]
#[CoversClass(DirectoryConfigureCommand::class)]
#[CoversClass(DirectoryTestCommand::class)]
#[Group('database')]
#[Group('directory')]
final class DirectorySignInTest extends WebTestCase
{
    private KernelBrowser $client;
    private AccountFixtures $fixtures;

    protected function setUp(): void
    {
        TestDirectories::tlsDirectory();
        $this->client = self::createClient([], ['HTTP_ACCEPT_LANGUAGE' => 'en', 'REMOTE_ADDR' => self::address()]);
        $this->fixtures = new AccountFixtures(self::getContainer());
    }

    protected function tearDown(): void
    {
        // Not set when the test directories are missing and setUp() skipped.
        if (isset($this->fixtures)) {
            $this->fixtures->cleanUp();
        }
        parent::tearDown();
    }

    public function testFirstSignInCreatesTheDirectoryAccount(): void
    {
        $tenant = $this->ldapTenant();
        $this->login($tenant, 'alice', 'alice-password-123');
        self::assertResponseRedirects('/');

        $alice = $this->user($tenant, 'alice');
        self::assertSame(AccountOrigin::Directory, $alice->origin());
        self::assertSame('Alice Admin', $alice->displayName());
        self::assertSame('alice@example.test', $alice->email());
        self::assertSame(TenantRole::User, $alice->role());
        self::assertContains('account.provisioned', $this->auditActions($tenant));

        // The second sign-in finds the same account; case does not matter.
        $this->client->restart();
        $this->login($tenant, 'ALICE', 'alice-password-123');
        self::assertResponseRedirects('/');
        self::assertSame($alice->id(), $this->user($tenant, 'alice')->id());
        self::assertEquals(1, $this->connection()->fetchOne('SELECT COUNT(*) FROM users WHERE tenant_id = ?', [$tenant->id()->value]));
        $this->client->request('GET', '/vault/generator');
        self::assertResponseIsSuccessful('a directory session continues');
    }

    public function testWrongPasswordsAndUnknownNamesFailAlike(): void
    {
        $tenant = $this->ldapTenant();
        $this->login($tenant, 'bob', 'bob-password-123');
        $this->client->restart();

        $messages = [];
        foreach ([['bob', 'wrong password'], ['nobody', 'whatever-123'], ['dave', 'dave-password-123'], ['bob', ''], ['*', 'bob-password-123']] as [$name, $password]) {
            $this->client->setServerParameter('REMOTE_ADDR', self::address());
            $this->login($tenant, $name, $password);
            self::assertResponseRedirects('/login');
            $this->client->followRedirect();
            $messages[] = $this->client->getCrawler()->filter('[role=alert]')->text();
        }
        self::assertCount(1, array_unique($messages));
        self::assertEquals(2, $this->connection()->fetchOne('SELECT failed_logins FROM users WHERE tenant_id = ? AND username_canonical = ?', [$tenant->id()->value, 'bob']), 'the wrong and the empty password of the known account count, nothing else');
        self::assertEquals(1, $this->connection()->fetchOne('SELECT COUNT(*) FROM users WHERE tenant_id = ?', [$tenant->id()->value]), 'no accounts for unknown or disabled names');
    }

    public function testGuessesAreLimitedPerNameFromAnyAddress(): void
    {
        $tenant = $this->ldapTenant();
        $limiter = self::getContainer()->get('limiter.keystead_directory_sign_in');
        foreach (['user07', 'user08'] as $name) {
            $limiter->create('EXLDAP|'.hash('sha256', $name))->reset();
        }

        // A name without a Keystead account, guessed from changing addresses.
        for ($i = 0; $i < 5; ++$i) {
            $this->client->setServerParameter('REMOTE_ADDR', self::address());
            $this->login($tenant, 'user07', 'guess-'.$i);
            self::assertResponseRedirects('/login');
        }
        $this->client->setServerParameter('REMOTE_ADDR', self::address());
        $this->login($tenant, 'user07', 'user07-password-123');
        self::assertResponseRedirects('/login', null, 'the directory is not asked again for a while');
        self::assertEquals(0, $this->connection()->fetchOne('SELECT COUNT(*) FROM users WHERE tenant_id = ?', [$tenant->id()->value]));

        // A success resets the count.
        for ($i = 0; $i < 4; ++$i) {
            $this->login($tenant, 'user08', 'guess-'.$i);
        }
        $this->login($tenant, 'user08', 'user08-password-123');
        self::assertResponseRedirects('/');
        $this->client->restart();
        for ($i = 0; $i < 4; ++$i) {
            $this->client->setServerParameter('REMOTE_ADDR', self::address());
            $this->login($tenant, 'user08', 'guess-'.$i);
        }
        $this->client->setServerParameter('REMOTE_ADDR', self::address());
        $this->login($tenant, 'user08', 'user08-password-123');
        self::assertResponseRedirects('/');
    }

    public function testActiveDirectorySignInRefusesDisabledAndExpiredAccounts(): void
    {
        $tenant = $this->fixtures->tenant('ACMEAD');
        TestDirectories::configure(self::getContainer(), $tenant, TestDirectories::samba(), 'keystead-reader-password-123');
        $this->useSource($tenant, 'active_directory');

        $this->login($tenant, 'carol', 'carol-password-123');
        self::assertResponseRedirects('/');
        self::assertMatchesRegularExpression('/^[0-9a-f-]{36}$/', (string) $this->user($tenant, 'carol')->externalId());

        foreach (['dave', 'erin'] as $name) {
            $this->client->restart();
            $this->client->setServerParameter('REMOTE_ADDR', self::address());
            $this->login($tenant, $name, $name.'-password-123');
            self::assertResponseRedirects('/login', message: $name);
        }
    }

    public function testUnreachableDirectoryFailsWithoutCountingAndEmergencyAdminsStillSignIn(): void
    {
        $tenant = $this->ldapTenant();
        $this->login($tenant, 'bob', 'bob-password-123');
        $admin = $this->fixtures->user($tenant, 'notfall', TenantRole::TenantAdmin);
        $this->connection()->update('users', ['emergency_access' => true], ['id' => $admin->id()], ['emergency_access' => 'boolean']);
        $this->connection()->executeStatement("UPDATE directory_connections SET hosts = '[\"no-such-host.invalid\"]', timeout_seconds = 2 WHERE tenant_id = ?", [$tenant->id()->value]);

        $this->client->restart();
        $this->login($tenant, 'bob', 'bob-password-123');
        self::assertResponseRedirects('/login');
        self::assertContains('directory.unavailable', $this->auditActions($tenant));
        self::assertEquals(0, $this->connection()->fetchOne('SELECT failed_logins FROM users WHERE tenant_id = ? AND username_canonical = ?', [$tenant->id()->value, 'bob']));

        $this->login($tenant, 'notfall', AccountFixtures::PASSWORD);
        self::assertResponseRedirects('/account/second-factor', message: 'the emergency administrator signs in locally');
    }

    public function testADirectoryNameTakenByALocalAccountIsAConflict(): void
    {
        $tenant = $this->ldapTenant();
        $this->connection()->update('tenants', ['extra_local_accounts' => true], ['id' => $tenant->id()->value], ['extra_local_accounts' => 'boolean']);
        $this->fixtures->user($tenant, 'carol');

        $this->login($tenant, 'carol', 'carol-password-123');
        self::assertResponseRedirects('/login', message: 'the directory password does not open the local account');
        $this->client->restart();
        $this->login($tenant, 'carol', AccountFixtures::PASSWORD);
        self::assertResponseRedirects('/', message: 'the local account keeps working');
    }

    public function testSessionsEndWhenTheTenantStopsUsingTheDirectory(): void
    {
        $tenant = $this->ldapTenant();
        $this->login($tenant, 'alice', 'alice-password-123');
        $this->client->request('GET', '/vault/generator');
        self::assertResponseIsSuccessful();

        $this->useSource($tenant, 'local');
        $this->client->request('GET', '/vault/generator');
        self::assertResponseRedirects('/login');
    }

    public function testRunningSessionsFollowTheDirectory(): void
    {
        $tenant = $this->ldapTenant();
        $this->login($tenant, 'alice', 'alice-password-123');
        $this->client->request('GET', '/vault/generator');
        self::assertResponseIsSuccessful();

        // Directory unreachable: the session continues within the grace period ...
        $this->connection()->executeStatement("UPDATE directory_connections SET hosts = '[\"no-such-host.invalid\"]', timeout_seconds = 1 WHERE tenant_id = ?", [$tenant->id()->value]);
        $this->checkedMinutesAgo($tenant, 'alice', 10);
        $this->client->request('GET', '/vault/generator');
        self::assertResponseIsSuccessful('a short outage does not end sessions');
        // ... but not after it.
        $this->checkedMinutesAgo($tenant, 'alice', 120);
        $this->client->request('GET', '/vault/generator');
        self::assertResponseRedirects('/login');

        // The directory no longer lets the person sign in: the session ends at the next check.
        $this->client->restart();
        $bob = $this->ldapTenant();
        $this->login($bob, 'bob', 'bob-password-123');
        $this->client->request('GET', '/vault/generator');
        self::assertResponseIsSuccessful();
        $this->connection()->executeStatement("UPDATE directory_connections SET user_filter = '(&(objectClass=inetOrgPerson)(!(uid=bob)))' WHERE tenant_id = ?", [$bob->id()->value]);
        $this->checkedMinutesAgo($bob, 'bob', 6);
        $this->client->request('GET', '/vault/generator');
        self::assertResponseRedirects('/login');
        self::assertContains('session.ended_by_directory', $this->auditActions($bob));
    }

    public function testCommandsConfigureAndTestTheConnection(): void
    {
        $tenant = $this->fixtures->tenant('CLIDIR');
        $prefix = $tenant->prefix()->value;
        $dir = TestDirectories::tlsDirectory();

        $configure = $this->command('keystead:directory:configure', [
            'prefix' => $prefix,
            '--type' => 'ldap',
            '--host' => [TestDirectories::host('openldap')],
            '--transport' => 'starttls',
            '--ca-file' => $dir.'/ca-openldap.crt',
            '--bind-dn' => 'cn=keystead-reader,ou=service,dc=example,dc=test',
            '--base-dn' => 'ou=people,dc=example,dc=test',
            '--password-stdin' => true,
        ], ['reader-password-123']);
        self::assertSame(Command::SUCCESS, $configure->getStatusCode(), $configure->getDisplay());
        self::assertContains('directory.configured', $this->auditActions($tenant));
        $stored = $this->connection()->fetchOne('SELECT bind_password FROM directory_connections WHERE tenant_id = ?', [$tenant->id()->value]);
        self::assertIsString($stored);
        self::assertStringNotContainsString('reader-password-123', $stored, 'stored encrypted');

        $test = $this->command('keystead:directory:test', ['prefix' => $prefix, '--user' => 'alice', '--check-password' => true, '--password-stdin' => true], ['alice-password-123']);
        self::assertSame(Command::SUCCESS, $test->getStatusCode(), $test->getDisplay());
        self::assertStringContainsString('service account accepted', $test->getDisplay());
        self::assertStringContainsString('Password accepted', $test->getDisplay());
        self::assertEquals(0, $this->connection()->fetchOne('SELECT COUNT(*) FROM users WHERE tenant_id = ?', [$tenant->id()->value]), 'testing creates no account');

        $wrong = $this->command('keystead:directory:configure', ['prefix' => $prefix, '--bind-password' => true, '--password-stdin' => true], ['wrong-password']);
        self::assertSame(Command::SUCCESS, $wrong->getStatusCode());
        $failing = $this->command('keystead:directory:test', ['prefix' => $prefix]);
        self::assertSame(Command::FAILURE, $failing->getStatusCode());
        self::assertStringContainsString('refused the service account', $failing->getDisplay());

        self::assertSame(Command::INVALID, $this->command('keystead:directory:configure', ['prefix' => $prefix, '--host' => ['ldap://bad']])->getStatusCode());
        self::assertSame(Command::INVALID, $this->command('keystead:directory:configure', ['prefix' => $prefix, '--type' => 'active_directory'])->getStatusCode(), 'the type does not change');

        // The tenant can now switch to this directory, and only to this type.
        self::assertSame(Command::FAILURE, $this->command('keystead:tenant:sign-in', ['prefix' => $prefix, '--source' => 'active_directory'])->getStatusCode());
        $admin = $this->fixtures->user($tenant, 'notfall', TenantRole::TenantAdmin);
        $this->command('keystead:account:emergency', ['login' => $prefix.'\\notfall', 'access' => 'on']);
        unset($admin);
        $switch = $this->command('keystead:tenant:sign-in', ['prefix' => $prefix, '--source' => 'ldap']);
        self::assertSame(Command::SUCCESS, $switch->getStatusCode(), $switch->getDisplay());
    }

    private function checkedMinutesAgo(Tenant $tenant, string $username, int $minutes): void
    {
        $this->connection()->update('users', ['directory_checked_at' => new \DateTimeImmutable('-'.$minutes.' minutes')], ['tenant_id' => $tenant->id()->value, 'username_canonical' => $username], ['directory_checked_at' => 'datetime_immutable']);
        self::getContainer()->get(EntityManagerInterface::class)->clear();
    }

    private function ldapTenant(): Tenant
    {
        $tenant = $this->fixtures->tenant('EXLDAP');
        TestDirectories::configure(self::getContainer(), $tenant, TestDirectories::openLdap(), 'reader-password-123');
        $this->useSource($tenant, 'ldap');

        return $tenant;
    }

    private function useSource(Tenant $tenant, string $source): void
    {
        $this->connection()->update('tenants', ['auth_source' => $source], ['id' => $tenant->id()->value]);
        self::getContainer()->get(EntityManagerInterface::class)->clear();
    }

    private function login(Tenant $tenant, string $username, string $password): void
    {
        $crawler = $this->client->request('GET', '/login');
        $this->client->submit($crawler->selectButton('Sign in')->form(['_username' => $tenant->prefix()->value.'\\'.$username, '_password' => $password]));
    }

    private function user(Tenant $tenant, string $username): TenantUser
    {
        $em = self::getContainer()->get(EntityManagerInterface::class);
        $em->clear();
        $user = self::getContainer()->get(TenantContext::class)->runAs($tenant->id(), static fn (): ?TenantUser => $em->getRepository(TenantUser::class)->findOneBy(['usernameCanonical' => $username]));
        self::assertInstanceOf(TenantUser::class, $user);

        return $user;
    }

    /**
     * @param array<string, mixed> $input
     * @param list<string>         $lines
     */
    private function command(string $name, array $input, array $lines = []): CommandTester
    {
        $tester = new CommandTester(new Application(self::$kernel ?? self::bootKernel())->find($name));
        $tester->setInputs($lines);
        $tester->execute($input, ['interactive' => false]);

        return $tester;
    }

    /**
     * @return list<mixed>
     */
    private function auditActions(Tenant $tenant): array
    {
        return $this->connection()->fetchFirstColumn('SELECT action FROM audit_events WHERE tenant_id = ? ORDER BY sequence', [$tenant->id()->value]);
    }

    private function connection(): Connection
    {
        return self::getContainer()->get(Connection::class);
    }

    private static function address(): string
    {
        return '10.'.random_int(0, 255).'.'.random_int(0, 255).'.'.random_int(1, 254);
    }
}
