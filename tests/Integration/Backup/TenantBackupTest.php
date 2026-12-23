<?php

declare(strict_types=1);

namespace Keystead\Tests\Integration\Backup;

use Doctrine\DBAL\Connection;
use Doctrine\ORM\EntityManagerInterface;
use Keystead\Audit\Actor;
use Keystead\Audit\AuditChainVerifier;
use Keystead\Audit\AuditChainWalk;
use Keystead\Backup\BackupFile;
use Keystead\Backup\BackupHeader;
use Keystead\Backup\BackupKey;
use Keystead\Backup\BackupReader;
use Keystead\Backup\BackupVerifier;
use Keystead\Backup\RestoreRefused;
use Keystead\Backup\TenantBackups;
use Keystead\Backup\TenantBackupWriter;
use Keystead\Backup\TenantRestore;
use Keystead\Backup\TenantSchema;
use Keystead\Crypto\RootKey\RootKeyFile;
use Keystead\Crypto\RootKey\RootKeyProvider;
use Keystead\Crypto\SecretStream;
use Keystead\Crypto\SymmetricKey;
use Keystead\Identity\Account\TenantUser;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tenancy\TenantDataEraser;
use Keystead\Tests\Support\AccountFixtures;
use Keystead\Vault\Domain\Item;
use Keystead\Vault\Domain\ItemMetadata;
use Keystead\Vault\Domain\ItemType;
use Keystead\Vault\Domain\SecretFields;
use Keystead\Vault\Vault;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;
use Symfony\Component\Filesystem\Filesystem;

/**
 * Backs up a tenant with accounts, a vault item and a binary attachment,
 * checks the file, restores it after changes, and detects tampering and a
 * missing root key (ADR 0042).
 */
#[CoversClass(TenantBackups::class)]
#[CoversClass(TenantBackupWriter::class)]
#[CoversClass(BackupReader::class)]
#[CoversClass(BackupVerifier::class)]
#[CoversClass(TenantRestore::class)]
#[CoversClass(TenantSchema::class)]
#[CoversClass(BackupFile::class)]
#[CoversClass(BackupHeader::class)]
#[CoversClass(BackupKey::class)]
#[CoversClass(SecretStream::class)]
#[CoversClass(AuditChainWalk::class)]
#[Group('database')]
final class TenantBackupTest extends KernelTestCase
{
    private const string PASSWORD = 'backup-marker-pw-5e1a';

    private AccountFixtures $fixtures;
    private Tenant $tenant;
    private TenantUser $user;
    private string $itemId;
    private string $attachmentId;
    private string $attachmentBytes;
    private string $directory;
    private string $rootFile;

    protected function setUp(): void
    {
        self::bootKernel();
        $container = self::getContainer();
        $this->rootFile = (string) file_get_contents($container->get(RootKeyProvider::class)->path());
        $this->directory = sys_get_temp_dir().'/keystead-tenant-backup-'.bin2hex(random_bytes(4));
        $this->fixtures = new AccountFixtures($container);
        $this->tenant = $this->fixtures->tenant('BACKUP');
        $this->user = $this->fixtures->user($this->tenant, 'keeper');
        $this->fixtures->enableTotp($this->user, $this->tenant);
        $this->attachmentBytes = "\x00\xff\xfe binary \x80".random_bytes(3000);
        [$this->itemId, $this->attachmentId] = $this->inTenant(function (Vault $vault, TenantUser $user): array {
            $item = $vault->createItem($vault->personalRoot($user), ItemType::Login, new ItemMetadata('Backup item title'), new SecretFields(['password' => self::PASSWORD]), $user);
            $attachment = $vault->addAttachment($item, 'scan.bin', $this->attachmentBytes, $user);

            return [$item->id(), $attachment->id()];
        });
    }

    protected function tearDown(): void
    {
        $container = self::getContainer();
        $rootKeys = $container->get(RootKeyProvider::class);
        file_put_contents($rootKeys->path(), $this->rootFile);
        chmod($rootKeys->path(), 0o600);
        $rootKeys->reset();
        $container->get(Connection::class)->transactional(fn () => $container->get(TenantDataEraser::class)->erase($this->tenant->id()));
        $this->fixtures->cleanUp();
        new Filesystem()->remove($this->directory);
        parent::tearDown();
    }

    public function testABackupIsCheckedAndRestoresTheTenant(): void
    {
        $container = self::getContainer();
        [$result, $report] = $container->get(TenantBackups::class)->backUp($this->tenant->id(), Actor::cli(), $this->directory);

        self::assertTrue($report->intact(), implode(' ', $report->problems));
        self::assertTrue($report->restorable(), implode(' ', $report->notes));
        self::assertSame($this->tenant->prefix()->value, $report->prefix);
        self::assertSame(1, $report->counts['items'] ?? 0);
        self::assertSame(1, $report->counts['item_attachment_contents'] ?? 0);
        self::assertArrayNotHasKey('user_sessions', $report->counts);
        self::assertGreaterThan(3, $report->auditEvents);
        self::assertSame('0640', substr(\sprintf('%o', fileperms($result->path)), -4));
        $file = (string) file_get_contents($result->path);
        foreach (['keeper', 'Backup item title', self::PASSWORD, $this->tenant->prefix()->value] as $plaintext) {
            self::assertStringNotContainsString($plaintext, $file, 'The backup must not contain plaintext.');
        }
        $connection = $container->get(Connection::class);
        self::assertEquals(1, $connection->fetchOne("SELECT COUNT(*) FROM platform_audit_events WHERE action = 'tenant.backup_created' AND subject_id = ?", [$this->tenant->id()->value]));

        // Changes after the backup: the item is deleted, another one added.
        $this->inTenant(function (Vault $vault, TenantUser $user): void {
            $vault->createItem($vault->personalRoot($user), ItemType::Note, new ItemMetadata('Added later'), new SecretFields(['note' => 'later']), $user);
            $item = $this->item($this->itemId);
            $vault->delete($item, $user);
        });

        $container->get(TenantRestore::class)->restore($result->path, Actor::cli());

        self::assertEquals(1, $connection->fetchOne('SELECT COUNT(*) FROM items WHERE tenant_id = ?', [$this->tenant->id()->value]));
        $this->inTenant(function (Vault $vault, TenantUser $user): void {
            $item = $this->item($this->itemId);
            self::assertSame(self::PASSWORD, $vault->reveal($item, $user)->get('password'));
            self::assertSame($this->attachmentBytes, $vault->openAttachment($item, $this->attachmentId, $user)['content']);
        });
        $chain = $container->get(AuditChainVerifier::class)->verifyTenant($this->tenant->id()->value);
        self::assertTrue($chain->intact(), (string) $chain->problem);
        self::assertEquals(1, $connection->fetchOne("SELECT COUNT(*) FROM audit_events WHERE tenant_id = ? AND action = 'tenant.restored'", [$this->tenant->id()->value]));
        self::assertEquals(1, $connection->fetchOne("SELECT COUNT(*) FROM platform_audit_events WHERE action = 'tenant.restored' AND subject_id = ?", [$this->tenant->id()->value]));
    }

    public function testADeletedTenantIsRestored(): void
    {
        $container = self::getContainer();
        [$result] = $container->get(TenantBackups::class)->backUp($this->tenant->id(), Actor::cli(), $this->directory);
        $connection = $container->get(Connection::class);
        $connection->transactional(function () use ($container, $connection): void {
            $container->get(TenantDataEraser::class)->erase($this->tenant->id());
            $connection->delete('tenants', ['id' => $this->tenant->id()->value]);
        });

        $container->get(TenantRestore::class)->restore($result->path, Actor::cli());

        self::assertSame($this->tenant->prefix()->value, $connection->fetchOne('SELECT prefix FROM tenants WHERE id = ?', [$this->tenant->id()->value]));
        self::assertEquals(1, $connection->fetchOne("SELECT COUNT(*) FROM users WHERE tenant_id = ? AND username = 'keeper'", [$this->tenant->id()->value]));
    }

    public function testChangedOrTruncatedFilesAreRefused(): void
    {
        $container = self::getContainer();
        [$result] = $container->get(TenantBackups::class)->backUp($this->tenant->id(), Actor::cli(), $this->directory);
        $verifier = $container->get(BackupVerifier::class);
        $original = (string) file_get_contents($result->path);

        $flipped = $original;
        $position = intdiv(\strlen($flipped), 2);
        $flipped[$position] = \chr(\ord($flipped[$position]) ^ 0x01);
        file_put_contents($result->path, $flipped);
        self::assertFalse($verifier->verify($result->path)->intact());

        file_put_contents($result->path, substr($original, 0, \strlen($original) - 40));
        self::assertFalse($verifier->verify($result->path)->intact());

        file_put_contents($result->path, str_replace('"keystead_version":"', '"keystead_version":"x', $original));
        self::assertFalse($verifier->verify($result->path)->intact());

        file_put_contents($result->path, $original);
        self::assertTrue($verifier->verify($result->path)->intact());

        $this->expectException(RestoreRefused::class);
        file_put_contents($result->path, $flipped);
        $container->get(TenantRestore::class)->restore($result->path, Actor::cli());
    }

    public function testWithoutItsRootKeyABackupCannotBeRead(): void
    {
        $container = self::getContainer();
        [$result] = $container->get(TenantBackups::class)->backUp($this->tenant->id(), Actor::cli(), $this->directory);
        $rootKeys = $container->get(RootKeyProvider::class);
        file_put_contents($rootKeys->path(), RootKeyFile::line(SymmetricKey::generate())."\n");
        $rootKeys->reset();

        $report = $container->get(BackupVerifier::class)->verify($result->path);

        self::assertFalse($report->intact());
        self::assertStringContainsString('which is not in', implode(' ', $report->problems));
    }

    public function testOnlyTheNewestBackupsAreKept(): void
    {
        $backups = self::getContainer()->get(TenantBackups::class);
        mkdir($this->directory, 0o750, true);
        for ($i = 0; $i < 16; ++$i) {
            touch($this->directory.'/keystead-tenant-'.$this->tenant->id()->value.'-2000010100'.\sprintf('%04d', $i).'-00000000.ksbackup');
        }
        $backups->backUp($this->tenant->id(), Actor::cli(), $this->directory);

        $kept = $backups->list($this->tenant->id(), $this->directory);
        self::assertCount(14, $kept);
        self::assertStringNotContainsString('-20000101', $kept[0]);
    }

    private function item(string $id): Item
    {
        $item = self::getContainer()->get(EntityManagerInterface::class)->find(Item::class, $id);
        self::assertInstanceOf(Item::class, $item);

        return $item;
    }

    /**
     * @template T
     *
     * @param callable(Vault, TenantUser): T $callback
     *
     * @return T
     */
    private function inTenant(callable $callback): mixed
    {
        $container = self::getContainer();
        $em = $container->get(EntityManagerInterface::class);

        return $container->get(TenantContext::class)->runAs($this->tenant->id(), function () use ($callback, $container, $em): mixed {
            $em->clear();
            $user = $em->find(TenantUser::class, $this->user->id());
            self::assertInstanceOf(TenantUser::class, $user);

            return $callback($container->get(Vault::class), $user);
        });
    }
}
