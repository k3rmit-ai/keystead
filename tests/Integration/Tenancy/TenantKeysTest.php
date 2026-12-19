<?php

declare(strict_types=1);

namespace Keystead\Tests\Integration\Tenancy;

use Doctrine\DBAL\Connection;
use Doctrine\ORM\EntityManagerInterface;
use Keystead\Crypto\AssociatedData;
use Keystead\Crypto\DecryptionFailed;
use Keystead\Crypto\RootKey\RootKeyFile;
use Keystead\Crypto\RootKey\RootKeyProvider;
use Keystead\Crypto\RootKey\RootKeyUnavailable;
use Keystead\Crypto\SymmetricKey;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Context\TenantContextViolation;
use Keystead\Tenancy\Domain\AdminVisibility;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tenancy\Domain\TenantPrefix;
use Keystead\Tenancy\Key\KeyHealthCheck;
use Keystead\Tenancy\Key\RootKeyRewrap;
use Keystead\Tenancy\Key\TenantKey;
use Keystead\Tenancy\Key\TenantKeyMissing;
use Keystead\Tenancy\Key\TenantKeyRotation;
use Keystead\Tenancy\Key\TenantKeys;
use Keystead\Tenancy\Key\TenantKeyState;
use Keystead\Tenancy\TenantProvisioner;
use Keystead\Tenancy\TenantRepository;
use Keystead\Tests\Fixtures\Tenancy\SecretStore;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;
use Symfony\Component\Clock\MockClock;
use Symfony\Component\Clock\NativeClock;
use Symfony\Component\EventDispatcher\EventDispatcher;

#[CoversClass(TenantKeys::class)]
#[CoversClass(TenantKey::class)]
#[CoversClass(TenantKeyRotation::class)]
#[CoversClass(RootKeyRewrap::class)]
#[CoversClass(TenantProvisioner::class)]
#[CoversClass(KeyHealthCheck::class)]
#[Group('database')]
final class TenantKeysTest extends KernelTestCase
{
    private EntityManagerInterface $em;
    private Connection $connection;
    private TenantContext $context;
    private TenantKeys $keys;
    private SecretStore $store;
    private RootKeyProvider $rootKeys;
    private string $originalRootFile;

    /** @var list<Tenant> */
    private array $tenants = [];

    protected function setUp(): void
    {
        self::bootKernel();
        $container = self::getContainer();
        $this->em = $container->get(EntityManagerInterface::class);
        $this->connection = $this->em->getConnection();
        $this->context = $container->get(TenantContext::class);
        $this->keys = $container->get(TenantKeys::class);
        $this->store = $container->get(SecretStore::class);
        $this->rootKeys = $container->get(RootKeyProvider::class);
        $this->originalRootFile = (string) file_get_contents($this->rootKeys->path());
        $this->store->createTable();
    }

    protected function tearDown(): void
    {
        $this->context->clear();
        $this->store->dropTable();
        $this->writeRootFile($this->originalRootFile);
        foreach ($this->tenants as $tenant) {
            $this->connection->delete('tenants', ['id' => $tenant->id()->value]);
        }
        parent::tearDown();
    }

    public function testNewTenantsGetAWrappedFirstKey(): void
    {
        $tenant = $this->tenant();
        $row = $this->connection->fetchAssociative('SELECT * FROM tenant_keys WHERE tenant_id = ?', [$tenant->id()->value]);

        self::assertIsArray($row);
        self::assertEquals(1, $row['version'] ?? null);
        self::assertSame(TenantKeyState::Active->value, $row['state'] ?? null);
        self::assertSame($this->rootKeys->ring()->primary()->id, $row['root_key_id'] ?? null);
        self::assertSame(1, $this->context->runAs($tenant->id(), fn (): int => \count($this->keys->all())));
    }

    public function testRoundTripInsideTheTenant(): void
    {
        $tenant = $this->tenant();

        $this->context->runAs($tenant->id(), function (): void {
            $this->store->store('s1', 'hunter2');
            self::assertSame('hunter2', $this->store->read('s1'));
        });
    }

    public function testEncryptionNeedsATenant(): void
    {
        $this->expectException(\LogicException::class);
        $this->keys->encrypt('x', AssociatedData::of('test-secret'));
    }

    /**
     * Even with the ciphertext in hand (database dump), another tenant cannot
     * decrypt it: different key, and the tenant is part of the context.
     */
    public function testAnotherTenantCannotDecrypt(): void
    {
        [$a, $b] = [$this->tenant(), $this->tenant()];
        $ciphertext = $this->context->runAs($a->id(), fn (): string => $this->keys->encrypt('secret of A', AssociatedData::of('test-secret', ['id' => 'x'])));

        $this->expectException(DecryptionFailed::class);
        $this->context->runAs($b->id(), fn (): string => $this->keys->decrypt($ciphertext, AssociatedData::of('test-secret', ['id' => 'x'])));
    }

    public function testTamperedWrappedKeyIsDetected(): void
    {
        $tenant = $this->tenant();
        $wrapped = $this->connection->fetchOne('SELECT wrapped_key FROM tenant_keys WHERE tenant_id = ?', [$tenant->id()->value]);
        $other = $this->tenant();
        // Swap in another tenant's wrapped key: bound to that tenant, so it must not unwrap here.
        $foreign = $this->connection->fetchOne('SELECT wrapped_key FROM tenant_keys WHERE tenant_id = ?', [$other->id()->value]);
        self::assertIsString($foreign);
        $this->connection->update('tenant_keys', ['wrapped_key' => $foreign], ['tenant_id' => $tenant->id()->value]);
        self::assertNotSame($wrapped, $foreign);
        $this->keys->reset();

        $this->expectException(DecryptionFailed::class);
        $this->context->runAs($tenant->id(), fn (): string => $this->keys->encrypt('x', AssociatedData::of('test-secret')));
    }

    public function testRotationReencryptsEverythingAndDeletesTheOldKey(): void
    {
        [$a, $b] = [$this->tenant(), $this->tenant()];
        $this->fill($a, 1100);
        $this->fill($b, 3);

        $result = self::getContainer()->get(TenantKeyRotation::class)->rotate($a->id());

        self::assertSame(2, $result->activeVersion);
        self::assertFalse($result->resumed);
        self::assertSame(1100, $result->reencrypted);
        self::assertSame([1], $result->deletedVersions);
        $this->context->runAs($a->id(), function (): void {
            self::assertSame([2 => 1100], $this->store->versions());
            self::assertSame('value 0', $this->store->read('0'));
            self::assertSame('value 1099', $this->store->read('1099'));
            self::assertSame([2], array_map(static fn (TenantKey $k): int => $k->version(), $this->keys->all()));
        });
        $this->context->runAs($b->id(), function (): void {
            self::assertSame([1 => 3], $this->store->versions(), 'other tenants are untouched');
            self::assertSame('value 2', $this->store->read('2'));
        });
    }

    public function testInterruptedRotationKeepsDataReadableAndCanBeFinished(): void
    {
        $tenant = $this->tenant();
        $this->fill($tenant, 1200);
        $rotation = self::getContainer()->get(TenantKeyRotation::class);
        $this->store->failAfterBatches = 1;

        try {
            $rotation->rotate($tenant->id());
            self::fail('The rotation should have been interrupted.');
        } catch (\RuntimeException $e) {
            self::assertSame('Interrupted on purpose.', $e->getMessage());
        }

        $this->keys->reset();
        $this->context->runAs($tenant->id(), function (): void {
            self::assertSame([1 => 700, 2 => 500], $this->store->versions());
            self::assertSame('value 0', $this->store->read('0'), 'already re-encrypted');
            self::assertSame('value 1199', $this->store->read('1199'), 'not yet re-encrypted');
            $states = array_map(static fn (TenantKey $k): string => $k->version().':'.$k->state()->value, $this->keys->all());
            self::assertSame(['1:retiring', '2:active'], $states);
            $this->store->store('new', 'written meanwhile');
        });

        $result = $rotation->rotate($tenant->id());

        self::assertTrue($result->resumed);
        self::assertSame(2, $result->activeVersion, 'no second new key');
        self::assertSame(700, $result->reencrypted);
        self::assertSame([1], $result->deletedVersions);
        $this->context->runAs($tenant->id(), function (): void {
            self::assertSame([2 => 1201], $this->store->versions());
            self::assertSame('value 1199', $this->store->read('1199'));
            self::assertSame('written meanwhile', $this->store->read('new'));
        });
    }

    /**
     * A writer that picked the old key just before the rotation writes with
     * it afterwards. The old key survives the grace period, and the value is
     * re-encrypted before the key is deleted.
     */
    public function testWritesWithTheOldKeyDuringTheGracePeriodAreNotLost(): void
    {
        $tenant = $this->tenant();
        $this->fill($tenant, 3);
        $straggler = $this->context->runAs($tenant->id(), fn (): array => ['id' => 'late'] + $this->store->raw('1'));
        $clock = new MockClock();
        $rotation = $this->rotation($clock, 300);

        $first = $rotation->rotate($tenant->id());
        self::assertFalse($first->finished());
        self::assertSame([1], $first->pendingVersions);
        self::assertSame([], $first->deletedVersions);

        // Same ciphertext under another id would not decrypt (the id is bound);
        // store it as the late write of value 1 under its own id instead.
        $this->context->runAs($tenant->id(), function () use ($straggler): void {
            $this->connection->delete(SecretStore::TABLE, ['id' => '1', 'tenant_id' => $this->context->current()->value]);
            $this->store->insertRaw(['id' => '1'] + $straggler);
            self::assertSame([1 => 1, 2 => 2], $this->store->versions());
        });

        $clock->sleep(120);
        self::assertSame([1], $rotation->rotate($tenant->id())->pendingVersions, 'still within the grace period');

        $clock->sleep(200);
        $done = $rotation->rotate($tenant->id());
        self::assertTrue($done->finished());
        self::assertSame([1], $done->deletedVersions);
        $this->context->runAs($tenant->id(), function (): void {
            self::assertSame([2 => 3], $this->store->versions());
            self::assertSame('value 1', $this->store->read('1'));
        });
    }

    public function testRotationStopsWhenADependentMakesNoProgress(): void
    {
        $tenant = $this->tenant();
        $this->fill($tenant, 2);
        $this->store->stuck = true;

        try {
            $this->expectException(\RuntimeException::class);
            $this->expectExceptionMessage('made no progress');
            self::getContainer()->get(TenantKeyRotation::class)->rotate($tenant->id());
        } finally {
            $this->store->stuck = false;
        }
    }

    public function testKeyVersionsCannotBeSwapped(): void
    {
        $tenant = $this->tenant();
        $this->fill($tenant, 1);
        $this->rotation(new MockClock(), 300)->rotate($tenant->id());
        $rows = $this->connection->fetchAllAssociative('SELECT version, wrapped_key FROM tenant_keys WHERE tenant_id = ? ORDER BY version', [$tenant->id()->value]);
        self::assertCount(2, $rows);
        foreach ([[0, 1], [1, 0]] as [$from, $to]) {
            $this->connection->update('tenant_keys', ['wrapped_key' => $rows[$from]['wrapped_key'] ?? ''], ['tenant_id' => $tenant->id()->value, 'version' => $rows[$to]['version'] ?? 0]);
        }
        $this->keys->reset();

        $this->expectException(DecryptionFailed::class);
        $this->context->runAs($tenant->id(), fn (): string => $this->store->read('0'));
    }

    public function testAnotherTenantsKeyIsNeverUnwrapped(): void
    {
        [$a, $b] = [$this->tenant(), $this->tenant()];
        $key = $this->context->runAs($a->id(), fn (): TenantKey => $this->keys->activeKey());

        $this->expectException(TenantContextViolation::class);
        $this->context->runAs($b->id(), fn () => $this->keys->verify($key));
    }

    public function testHealthCheckUnwrapsEveryKey(): void
    {
        $tenant = $this->tenant();
        $healthy = self::getContainer()->get(KeyHealthCheck::class)->problems();
        self::assertSame([], $healthy);

        $other = $this->tenant();
        $foreign = $this->connection->fetchOne('SELECT wrapped_key FROM tenant_keys WHERE tenant_id = ?', [$other->id()->value]);
        $this->connection->update('tenant_keys', ['wrapped_key' => $foreign], ['tenant_id' => $tenant->id()->value]);
        $this->keys->reset();

        $problems = self::getContainer()->get(KeyHealthCheck::class)->problems();
        self::assertCount(1, $problems);
        self::assertStringContainsString('cannot be unwrapped', $problems[0]);
    }

    public function testDataOfADeletedKeyVersionIsUnreadable(): void
    {
        $tenant = $this->tenant();
        $old = $this->context->runAs($tenant->id(), fn (): string => $this->keys->encrypt('kept elsewhere', AssociatedData::of('test-secret')));
        self::getContainer()->get(TenantKeyRotation::class)->rotate($tenant->id());

        $this->expectException(TenantKeyMissing::class);
        $this->context->runAs($tenant->id(), fn (): string => $this->keys->decrypt($old, AssociatedData::of('test-secret')));
    }

    public function testDeletingATenantDeletesItsKeys(): void
    {
        $tenant = $this->tenant();
        $repository = self::getContainer()->get(TenantRepository::class);
        $entity = $repository->find($tenant->id());
        self::assertNotNull($entity);

        $repository->remove($entity);

        self::assertEquals(0, $this->connection->fetchOne('SELECT COUNT(*) FROM tenant_keys WHERE tenant_id = ?', [$tenant->id()->value]));
    }

    public function testRootKeyRotationByRewrapping(): void
    {
        $tenant = $this->tenant();
        $this->fill($tenant, 2);
        $oldId = $this->rootKeys->ring()->primary()->id;

        $newKey = SymmetricKey::generate();
        $this->writeRootFile(RootKeyFile::line($newKey)."\n".$this->originalRootFile);
        $rewrapped = self::getContainer()->get(RootKeyRewrap::class)->run();

        self::assertGreaterThanOrEqual(1, $rewrapped);
        self::assertNotSame($oldId, $this->rootKeys->ring()->primary()->id);
        self::assertSame($this->rootKeys->ring()->primary()->id, $this->connection->fetchOne('SELECT root_key_id FROM tenant_keys WHERE tenant_id = ?', [$tenant->id()->value]));
        self::assertSame(0, self::getContainer()->get(RootKeyRewrap::class)->run(), 'idempotent');

        // Old key removed: everything still decrypts.
        $this->writeRootFile(RootKeyFile::line($newKey)."\n");
        $this->keys->reset();
        self::assertSame('value 1', $this->context->runAs($tenant->id(), fn (): string => $this->store->read('1')));
        self::assertSame([], self::getContainer()->get(KeyHealthCheck::class)->problems());

        // Put the original key back as primary for the other tests.
        $this->writeRootFile($this->originalRootFile."\n".RootKeyFile::line($newKey)."\n");
        self::getContainer()->get(RootKeyRewrap::class)->run();
    }

    public function testMissingRootKeyIsReportedWithoutLeakingKeys(): void
    {
        $tenant = $this->tenant();
        $this->writeRootFile(RootKeyFile::line(SymmetricKey::generate())."\n");
        $this->keys->reset();

        // Only this tenant's problem matters (the test database may hold others).
        $mine = array_values(array_filter(
            self::getContainer()->get(KeyHealthCheck::class)->problems(),
            static fn (string $problem): bool => str_contains($problem, $tenant->prefix()->value),
        ));
        self::assertCount(1, $mine);
        self::assertStringContainsString('not in', $mine[0]);

        $this->expectException(RootKeyUnavailable::class);
        $this->context->runAs($tenant->id(), fn (): string => $this->keys->encrypt('x', AssociatedData::of('test-secret')));
    }

    public function testProvisioningWithoutRootKeyWritesNothing(): void
    {
        $container = self::getContainer();
        $missing = new RootKeyProvider('/nonexistent/root.key');
        $keys = new TenantKeys($this->em, $this->context, $missing, new NativeClock());
        $provisioner = new TenantProvisioner($this->em, $this->context, $keys, $missing, new NativeClock(), new EventDispatcher());
        $prefix = TenantPrefix::fromString('NOKEY'.bin2hex(random_bytes(3)));

        try {
            $provisioner->create($prefix, 'No key', AdminVisibility::Deny);
            self::fail('Expected RootKeyUnavailable');
        } catch (RootKeyUnavailable) {
        }

        self::assertNull($container->get(TenantRepository::class)->findByPrefix($prefix));
    }

    private function tenant(): Tenant
    {
        $tenant = self::getContainer()->get(TenantProvisioner::class)->create(
            TenantPrefix::fromString('KEY'.bin2hex(random_bytes(3)).\count($this->tenants)),
            'Key test',
            AdminVisibility::Deny,
        );

        return $this->tenants[] = $tenant;
    }

    private function rotation(MockClock $clock, int $grace): TenantKeyRotation
    {
        return new TenantKeyRotation($this->em, $this->context, $this->keys, $clock, new EventDispatcher(), [$this->store], $grace);
    }

    private function fill(Tenant $tenant, int $count): void
    {
        $this->context->runAs($tenant->id(), function () use ($count): void {
            for ($i = 0; $i < $count; ++$i) {
                $this->store->store((string) $i, 'value '.$i);
            }
        });
    }

    private function writeRootFile(string $contents): void
    {
        file_put_contents($this->rootKeys->path(), $contents);
        chmod($this->rootKeys->path(), 0o600);
        $this->rootKeys->reset();
    }
}
