<?php

declare(strict_types=1);

namespace Keystead\Tests\Integration\Vault;

use Doctrine\DBAL\Connection;
use Doctrine\ORM\EntityManagerInterface;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Group\Groups;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tenancy\TenantLifecycle;
use Keystead\Tenancy\TenantRepository;
use Keystead\Tests\Support\AccountFixtures;
use Keystead\Vault\Crypto\ItemCrypto;
use Keystead\Vault\Domain\Folder;
use Keystead\Vault\Domain\Item;
use Keystead\Vault\Domain\ItemField;
use Keystead\Vault\Domain\ItemKeyShare;
use Keystead\Vault\Domain\ItemMetadata;
use Keystead\Vault\Domain\ItemType;
use Keystead\Vault\Domain\ItemVersion;
use Keystead\Vault\Domain\SecretFields;
use Keystead\Vault\NoAccess;
use Keystead\Vault\Vault;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;

#[CoversClass(Vault::class)]
#[CoversClass(ItemCrypto::class)]
#[CoversClass(Folder::class)]
#[CoversClass(Item::class)]
#[CoversClass(ItemVersion::class)]
#[CoversClass(ItemField::class)]
#[CoversClass(ItemKeyShare::class)]
#[Group('database')]
final class VaultTest extends KernelTestCase
{
    private const string PASSWORD = 'correct horse battery staple';

    private AccountFixtures $fixtures;
    private TenantContext $context;
    private Connection $connection;
    private Tenant $tenant;

    protected function setUp(): void
    {
        self::bootKernel();
        $this->fixtures = new AccountFixtures(self::getContainer());
        $this->context = self::getContainer()->get(TenantContext::class);
        $this->connection = self::getContainer()->get(Connection::class);
        $this->tenant = $this->fixtures->tenant('VAULT');
    }

    protected function tearDown(): void
    {
        $this->context->clear();
        $this->fixtures->cleanUp();
        parent::tearDown();
    }

    public function testAuthorCreatesAndRevealsAnItemEncryptedAtRest(): void
    {
        $alice = $this->fixtures->user($this->tenant, 'alice');
        $item = $this->in(fn (): Item => $this->createItem($this->user($alice)));

        $secrets = $this->in(fn (): SecretFields => $this->vault()->reveal($this->item($item), $this->user($alice)));
        self::assertSame(['notes' => 'rack 4', 'password' => self::PASSWORD], $secrets->all());

        $stored = implode("\n", array_filter($this->connection->fetchFirstColumn('SELECT ciphertext FROM item_fields WHERE tenant_id = ?', [$this->tenant->id()->value]), \is_string(...)));
        self::assertStringNotContainsString(self::PASSWORD, $stored);
        self::assertStringNotContainsString('rack 4', $stored);
        self::assertSame('Mail server', $this->connection->fetchOne('SELECT title FROM items WHERE id = ?', [$item->id()]), 'metadata stays searchable');

        $actions = $this->auditActions();
        self::assertContains('item.created', $actions);
        self::assertContains('item.secrets_revealed', $actions);
        $audit = implode("\n", array_filter($this->connection->fetchFirstColumn('SELECT context FROM audit_events WHERE tenant_id = ?', [$this->tenant->id()->value]), \is_string(...)));
        self::assertStringNotContainsString(self::PASSWORD, $audit);
        self::assertStringNotContainsString('Mail server', $audit, 'titles are not copied into the immutable audit log');
        self::assertStringContainsString('notes,password', $audit, 'field names, not values');
    }

    public function testOthersHaveNoAccessUntilShared(): void
    {
        [$alice, $bob] = [$this->fixtures->user($this->tenant, 'alice'), $this->fixtures->user($this->tenant, 'bob')];
        $item = $this->in(fn (): Item => $this->createItem($this->user($alice)));

        $this->assertNoAccess($item, $bob);

        $this->in(fn () => $this->vault()->grant($this->item($item), $this->user($bob), $this->user($alice)));
        self::assertSame(self::PASSWORD, $this->in(fn () => $this->vault()->reveal($this->item($item), $this->user($bob))->get('password')));

        // Keep Bob's share row, as a database backup would.
        $bobShare = $this->connection->fetchAssociative('SELECT * FROM item_key_shares WHERE item_id = ? AND principal_id = ?', [$item->id(), $bob->id()]);
        self::assertIsArray($bobShare);

        $this->in(fn () => $this->vault()->revoke($this->item($item), $this->user($bob), $this->user($alice)));
        $this->assertNoAccess($item, $bob);
        self::assertTrue($this->in(fn (): bool => $this->item($item)->rotationRecommended()), 'bob may have seen it');
        self::assertSame(2, $this->in(fn (): int => $this->item($item)->dataKeyVersion()), 'revoking replaces the data key');

        // Alice changes the password. Bob's old share (restored from a backup) does not open it.
        $this->in(fn () => $this->vault()->saveSecrets($this->item($item), new SecretFields(['password' => 'rotated-secret']), $this->user($alice)));
        self::assertFalse($this->in(fn (): bool => $this->item($item)->rotationRecommended()));
        $this->connection->insert('item_key_shares', $bobShare);
        $this->assertNoAccess($item, $bob);
        self::assertSame('rotated-secret', $this->in(fn () => $this->vault()->reveal($this->item($item), $this->user($alice))->get('password')));
        self::assertContains('item.access_denied', $this->auditActions());
    }

    public function testRevokingKeepsTheOtherPrincipals(): void
    {
        [$alice, $bob, $carol] = [$this->fixtures->user($this->tenant, 'alice'), $this->fixtures->user($this->tenant, 'bob'), $this->fixtures->user($this->tenant, 'carol')];
        $item = $this->in(fn (): Item => $this->createItem($this->user($alice)));
        $this->in(function () use ($item, $alice, $bob, $carol): void {
            $this->vault()->grant($this->item($item), $this->user($bob), $this->user($alice));
            $this->vault()->grant($this->item($item), $this->user($carol), $this->user($alice));
            $this->vault()->revoke($this->item($item), $this->user($bob), $this->user($alice));
            $this->vault()->saveSecrets($this->item($item), new SecretFields(['password' => 'v2']), $this->user($carol));
            self::assertSame('v2', $this->vault()->reveal($this->item($item), $this->user($alice))->get('password'));
            self::assertSame(self::PASSWORD, $this->vault()->reveal($this->item($item), $this->user($carol), 1)->get('password'), 'old versions stay readable for the remaining principals');
        });
        $this->assertNoAccess($item, $bob);
    }

    public function testChangesNeedAccessAndPersonalFoldersTheirOwner(): void
    {
        [$alice, $mallory] = [$this->fixtures->user($this->tenant, 'alice'), $this->fixtures->user($this->tenant, 'mallory')];
        $item = $this->in(fn (): Item => $this->createItem($this->user($alice)));

        foreach ([
            'save' => fn () => $this->vault()->saveSecrets($this->item($item), new SecretFields(['password' => 'x']), $this->user($mallory)),
            'describe' => fn () => $this->vault()->describe($this->item($item), new ItemMetadata('Hijacked'), $this->user($mallory)),
            'grant' => fn () => $this->vault()->grant($this->item($item), $this->user($mallory), $this->user($mallory)),
            'revoke' => fn () => $this->vault()->revoke($this->item($item), $this->user($alice), $this->user($mallory)),
            'history' => fn () => $this->vault()->history($this->item($item), $this->user($mallory)),
            'delete' => fn () => $this->vault()->delete($this->item($item), $this->user($mallory)),
        ] as $operation => $call) {
            try {
                $this->in($call);
                self::fail($operation.' must be refused');
            } catch (NoAccess) {
                $this->addToAssertionCount(1);
            }
        }
        $this->in(function () use ($alice, $mallory): void {
            $alicesRoot = $this->vault()->personalRoot($this->user($alice));
            foreach ([
                fn () => $this->vault()->createFolder('Sneaky', $alicesRoot, $this->user($mallory)),
                fn () => $this->vault()->createItem($alicesRoot, ItemType::Note, new ItemMetadata('Planted'), new SecretFields(['notes' => 'x']), $this->user($mallory)),
            ] as $call) {
                try {
                    $call();
                    self::fail('Writing into another user\'s personal folder must be refused.');
                } catch (\InvalidArgumentException) {
                    $this->addToAssertionCount(1);
                }
            }
        });
        self::assertSame(self::PASSWORD, $this->in(fn () => $this->vault()->reveal($this->item($item), $this->user($alice))->get('password')), 'the entity manager is still usable');
    }

    public function testPrincipalsOfAnotherTenantAreRefused(): void
    {
        $alice = $this->fixtures->user($this->tenant, 'alice');
        $item = $this->in(fn (): Item => $this->createItem($this->user($alice)));
        $mallory = $this->fixtures->user($this->fixtures->tenant('EVIL'), 'mallory');

        try {
            $this->in(fn () => $this->vault()->grant($this->item($item), $mallory, $this->user($alice)));
            self::fail('A principal of another tenant must be refused.');
        } catch (\InvalidArgumentException) {
        }
        self::assertSame(self::PASSWORD, $this->in(fn () => $this->vault()->reveal($this->item($item), $this->user($alice))->get('password')));
    }

    public function testGroupSharesFollowMembershipLive(): void
    {
        [$alice, $bob, $carol] = [$this->fixtures->user($this->tenant, 'alice'), $this->fixtures->user($this->tenant, 'bob'), $this->fixtures->user($this->tenant, 'carol')];
        $item = $this->in(function () use ($alice, $bob): Item {
            $groups = self::getContainer()->get(Groups::class);
            $ops = $groups->create('Ops');
            $groups->addMember($ops, $this->user($bob));

            return $this->createItem($this->user($alice), [$ops]);
        });

        self::assertSame(self::PASSWORD, $this->in(fn () => $this->vault()->reveal($this->item($item), $this->user($bob))->get('password')));
        $this->assertNoAccess($item, $carol);

        $this->in(function () use ($bob): void {
            $groups = self::getContainer()->get(Groups::class);
            $ops = $groups->find('Ops');
            self::assertNotNull($ops);
            $groups->removeMember($ops, $this->user($bob));
        });
        $this->assertNoAccess($item, $bob);
    }

    public function testVersionsKeepEarlierSecrets(): void
    {
        $alice = $this->fixtures->user($this->tenant, 'alice');
        $item = $this->in(fn (): Item => $this->createItem($this->user($alice)));

        $version = $this->in(fn (): ItemVersion => $this->vault()->saveSecrets($this->item($item), new SecretFields(['password' => 'new-secret']), $this->user($alice)));
        self::assertSame(2, $version->version());

        $this->in(function () use ($item, $alice): void {
            self::assertSame(['password' => 'new-secret'], $this->vault()->reveal($this->item($item), $this->user($alice))->all());
            self::assertSame(self::PASSWORD, $this->vault()->reveal($this->item($item), $this->user($alice), 1)->get('password'));
            self::assertSame([2, 1], array_map(static fn (ItemVersion $v): int => $v->version(), $this->vault()->history($this->item($item), $this->user($alice))));
        });
    }

    public function testSwappedCiphertextsAndSharesDoNotDecrypt(): void
    {
        [$alice, $bob] = [$this->fixtures->user($this->tenant, 'alice'), $this->fixtures->user($this->tenant, 'bob')];
        [$one, $two] = $this->in(fn (): array => [$this->createItem($this->user($alice)), $this->createItem($this->user($alice), [], 'Other')]);
        $this->in(fn () => $this->vault()->grant($this->item($one), $this->user($bob), $this->user($alice)));

        // A field of item two copied into item one is bound to item two.
        $foreign = $this->connection->fetchOne("SELECT f.ciphertext FROM item_fields f JOIN item_versions v ON v.id = f.version_id WHERE v.item_id = ? AND f.name = 'password'", [$two->id()]);
        $target = $this->connection->fetchOne("SELECT f.id FROM item_fields f JOIN item_versions v ON v.id = f.version_id WHERE v.item_id = ? AND f.name = 'password'", [$one->id()]);
        $this->connection->update('item_fields', ['ciphertext' => $foreign], ['id' => $target]);
        try {
            $this->in(fn () => $this->vault()->reveal($this->item($one), $this->user($alice)));
            self::fail('A swapped field must not decrypt.');
        } catch (\RuntimeException $e) {
            self::assertStringContainsString('damaged', $e->getMessage());
        }

        // Alice's share relabelled as Bob's: bound to Alice, it does not open for Bob.
        $this->connection->executeStatement('DELETE FROM item_key_shares WHERE item_id = ? AND principal_id = ?', [$two->id(), $bob->id()]);
        $this->connection->executeStatement('UPDATE item_key_shares SET principal_id = ? WHERE item_id = ? AND principal_id = ?', [$bob->id(), $two->id(), $alice->id()]);
        $this->expectException(\Keystead\Crypto\DecryptionFailed::class);
        $this->in(fn () => $this->vault()->reveal($this->item($two), $this->user($bob)));
    }

    public function testItemsAreInvisibleToOtherTenants(): void
    {
        $alice = $this->fixtures->user($this->tenant, 'alice');
        $item = $this->in(fn (): Item => $this->createItem($this->user($alice)));
        $other = $this->fixtures->tenant('VAULT');

        self::assertNull($this->context->runAs($other->id(), static fn () => self::getContainer()->get(EntityManagerInterface::class)->find(Item::class, $item->id())));
    }

    public function testDeletingAnItemRemovesEverything(): void
    {
        $alice = $this->fixtures->user($this->tenant, 'alice');
        $item = $this->in(fn (): Item => $this->createItem($this->user($alice)));

        $this->in(fn () => $this->vault()->delete($this->item($item), $this->user($alice)));

        foreach (['items' => 'id', 'item_versions' => 'item_id', 'item_key_shares' => 'item_id'] as $table => $column) {
            self::assertEquals(0, $this->connection->fetchOne('SELECT COUNT(*) FROM '.$table.' WHERE '.$column.' = ?', [$item->id()]), $table);
        }
        self::assertEquals(0, $this->connection->fetchOne('SELECT COUNT(*) FROM item_fields WHERE tenant_id = ?', [$this->tenant->id()->value]));
        self::assertContains('item.deleted', $this->auditActions());
    }

    public function testFolders(): void
    {
        $alice = $this->fixtures->user($this->tenant, 'alice');
        $this->in(function () use ($alice): void {
            $root = $this->vault()->personalRoot($this->user($alice));
            self::assertSame($root->id(), $this->vault()->personalRoot($this->user($alice))->id(), 'one personal root');
            self::assertSame('alice', $root->personalOwner()?->username());

            $private = $this->vault()->createFolder('Private', $root, $this->user($alice));
            self::assertSame('alice', $private->personalOwner()?->username(), 'personal subfolders carry the owner');

            $shared = $this->vault()->createFolder('Infrastructure', null, $this->user($alice));
            $child = $this->vault()->createFolder('Servers', $shared, $this->user($alice));
            self::assertNull($child->personalOwner());

            foreach ([[$shared, $child], [$root, $shared], [$private, $shared], [$shared, $private]] as [$moved, $target]) {
                try {
                    $this->vault()->moveFolder($moved, $target, $this->user($alice));
                    self::fail(\sprintf('Moving %s into %s must be refused.', $moved->name(), $target->name()));
                } catch (\InvalidArgumentException) {
                    $this->addToAssertionCount(1);
                }
            }
            $other = $this->vault()->createFolder('Other', null, $this->user($alice));
            $this->vault()->moveFolder($child, $other, $this->user($alice));
            self::assertSame($other->id(), $child->parentId());
            self::assertSame(['Servers'], array_map(static fn (Folder $f): string => $f->name(), $this->vault()->subfolders($other)));
            $this->vault()->createItem($shared, ItemType::Note, new ItemMetadata('Keeps it busy'), new SecretFields(['notes' => 'x']), $this->user($alice));
            try {
                $this->vault()->deleteFolder($shared, $this->user($alice));
                self::fail('Only empty folders can be deleted.');
            } catch (\InvalidArgumentException) {
            }
            $busy = $this->vault()->itemsIn($shared)[0] ?? self::fail('item missing');
            $this->vault()->delete($busy, $this->user($alice));
            $this->vault()->deleteFolder($child, $this->user($alice));
            $this->vault()->deleteFolder($shared, $this->user($alice));
            $this->vault()->deleteFolder($other, $this->user($alice));
        });
    }

    public function testDeletingTheTenantOrTheUserDeletesTheirVault(): void
    {
        $alice = $this->fixtures->user($this->tenant, 'alice');
        $this->in(function () use ($alice): void {
            $sub = $this->vault()->createFolder('Deep', $this->vault()->personalRoot($this->user($alice)), $this->user($alice));
            $this->vault()->createItem($sub, ItemType::Note, new ItemMetadata('Note'), new SecretFields(['notes' => 'x']), $this->user($alice));
        });
        $this->connection->delete('users', ['id' => $alice->id()]);
        self::assertEquals(0, $this->connection->fetchOne('SELECT COUNT(*) FROM folders WHERE tenant_id = ?', [$this->tenant->id()->value]), 'personal tree removed with its owner');
        self::assertEquals(0, $this->connection->fetchOne('SELECT COUNT(*) FROM items WHERE tenant_id = ?', [$this->tenant->id()->value]));

        $bob = $this->fixtures->user($this->tenant, 'bob');
        $this->in(function () use ($bob): void {
            $shared = $this->vault()->createFolder('Shared', null, $this->user($bob));
            $level = $shared;
            for ($i = 0; $i < 20; ++$i) {
                $level = $this->vault()->createFolder('Level '.$i, $level, $this->user($bob));
            }
            $this->createItem($this->user($bob));
            $this->vault()->createItem($level, ItemType::Note, new ItemMetadata('Deep note'), new SecretFields(['notes' => 'y']), $this->user($bob));
        });
        // Through the lifecycle: MySQL 9.x does not cascade reliably when a
        // table is reached through two paths (see TenantDataEraser).
        $lifecycle = self::getContainer()->get(TenantLifecycle::class);
        $tenant = self::getContainer()->get(TenantRepository::class)->find($this->tenant->id()) ?? self::fail('tenant missing');
        $lifecycle->disable($tenant);
        $lifecycle->delete($tenant);
        foreach (['folders', 'items', 'item_versions', 'item_fields', 'item_key_shares'] as $table) {
            self::assertEquals(0, $this->connection->fetchOne('SELECT COUNT(*) FROM '.$table.' WHERE tenant_id = ?', [$this->tenant->id()->value]), $table);
        }
    }

    /**
     * @param list<\Keystead\Identity\Group\Group> $groups
     */
    private function createItem(TenantUser $author, array $groups = [], string $title = 'Mail server'): Item
    {
        return $this->vault()->createItem(
            $this->vault()->personalRoot($author),
            ItemType::Login,
            new ItemMetadata($title, 'postmaster', 'https://mail.example.com', ['mail', 'infra']),
            new SecretFields(['password' => self::PASSWORD, 'notes' => 'rack 4']),
            $author,
            $groups,
        );
    }

    private function assertNoAccess(Item $item, TenantUser $user): void
    {
        try {
            $this->in(fn () => $this->vault()->reveal($this->item($item), $this->user($user)));
            self::fail($user->username().' must not have access.');
        } catch (NoAccess) {
            $this->addToAssertionCount(1);
        }
    }

    /**
     * @template T
     *
     * @param callable(): T $callback
     *
     * @return T
     */
    private function in(callable $callback): mixed
    {
        return $this->context->runAs($this->tenant->id(), $callback);
    }

    private function vault(): Vault
    {
        return self::getContainer()->get(Vault::class);
    }

    private function user(TenantUser $user): TenantUser
    {
        $managed = self::getContainer()->get(EntityManagerInterface::class)->find(TenantUser::class, $user->id());
        self::assertInstanceOf(TenantUser::class, $managed);

        return $managed;
    }

    private function item(Item $item): Item
    {
        $managed = self::getContainer()->get(EntityManagerInterface::class)->find(Item::class, $item->id());
        self::assertInstanceOf(Item::class, $managed);

        return $managed;
    }

    /**
     * @return list<string>
     */
    private function auditActions(): array
    {
        return array_values(array_filter($this->connection->fetchFirstColumn('SELECT action FROM audit_events WHERE tenant_id = ? ORDER BY sequence', [$this->tenant->id()->value]), \is_string(...)));
    }
}
