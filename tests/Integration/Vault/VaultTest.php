<?php

declare(strict_types=1);

namespace Keystead\Tests\Integration\Vault;

use Doctrine\DBAL\Connection;
use Doctrine\ORM\EntityManagerInterface;
use Keystead\Access\Permission;
use Keystead\Identity\Account\TenantRole;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Group\GroupInUse;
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
use Keystead\Vault\RuleViolation;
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
        [$alice, $bob] = [$this->fixtures->user($this->tenant, 'alice', TenantRole::Manager), $this->fixtures->user($this->tenant, 'bob')];
        $item = $this->in(fn (): Item => $this->sharedItem($this->user($alice)));

        $this->assertNoAccess($item, $bob);

        $this->in(fn () => $this->vault()->setAccess($this->item($item), $this->user($bob), Permission::Read, $this->user($alice)));
        self::assertSame(self::PASSWORD, $this->in(fn () => $this->vault()->reveal($this->item($item), $this->user($bob))->get('password')));

        // Keep Bob's share row, as a database backup would.
        $bobShare = $this->connection->fetchAssociative('SELECT * FROM item_key_shares WHERE item_id = ? AND principal_id = ?', [$item->id(), $bob->id()]);
        self::assertIsArray($bobShare);

        $this->in(fn () => $this->vault()->setAccess($this->item($item), $this->user($bob), null, $this->user($alice)));
        $this->assertNoAccess($item, $bob);
        self::assertTrue($this->in(fn (): bool => $this->item($item)->rotationRecommended()), 'bob may have seen it');
        self::assertSame(2, $this->in(fn (): int => $this->item($item)->dataKeyVersion()), 'revoking replaces the data key');

        // Alice changes the password. Even with his ACL entry and his old
        // share restored from a backup, Bob cannot open the new data key.
        $this->in(fn () => $this->vault()->saveSecrets($this->item($item), new SecretFields(['password' => 'rotated-secret']), $this->user($alice)));
        self::assertFalse($this->in(fn (): bool => $this->item($item)->rotationRecommended()));
        $this->connection->insert('item_key_shares', $bobShare);
        $this->insertAcl('item', $item->id(), $bob->id(), Permission::Read);
        self::assertSame(Permission::Read, $this->in(fn (): Permission => $this->vault()->permission($this->item($item), $this->user($bob))));
        $this->assertNoAccess($item, $bob);
        self::assertSame('rotated-secret', $this->in(fn () => $this->vault()->reveal($this->item($item), $this->user($alice))->get('password')));
        self::assertContains('item.access_denied', $this->auditActions());
    }

    public function testRevokingKeepsTheOtherPrincipals(): void
    {
        [$alice, $bob, $carol] = [$this->fixtures->user($this->tenant, 'alice', TenantRole::Manager), $this->fixtures->user($this->tenant, 'bob'), $this->fixtures->user($this->tenant, 'carol')];
        $item = $this->in(fn (): Item => $this->sharedItem($this->user($alice)));
        $this->in(function () use ($item, $alice, $bob, $carol): void {
            $this->vault()->setAccess($this->item($item), $this->user($bob), Permission::Read, $this->user($alice));
            $this->vault()->setAccess($this->item($item), $this->user($carol), Permission::Write, $this->user($alice));
            $this->vault()->setAccess($this->item($item), $this->user($bob), null, $this->user($alice));
            $this->vault()->saveSecrets($this->item($item), new SecretFields(['password' => 'v2']), $this->user($carol));
            self::assertSame('v2', $this->vault()->reveal($this->item($item), $this->user($alice))->get('password'));
            self::assertSame(self::PASSWORD, $this->vault()->reveal($this->item($item), $this->user($carol), 1)->get('password'), 'old versions stay readable for the remaining principals');
        });
        $this->assertNoAccess($item, $bob);
    }

    public function testChangesNeedAccessAndPersonalFoldersTheirOwner(): void
    {
        [$alice, $mallory] = [$this->fixtures->user($this->tenant, 'alice', TenantRole::Manager), $this->fixtures->user($this->tenant, 'mallory')];
        $item = $this->in(fn (): Item => $this->sharedItem($this->user($alice)));

        foreach ([
            'save' => fn () => $this->vault()->saveSecrets($this->item($item), new SecretFields(['password' => 'x']), $this->user($mallory)),
            'describe' => fn () => $this->vault()->describe($this->item($item), new ItemMetadata('Hijacked'), $this->user($mallory)),
            'grant' => fn () => $this->vault()->setAccess($this->item($item), $this->user($mallory), Permission::Read, $this->user($mallory)),
            'revoke' => fn () => $this->vault()->setAccess($this->item($item), $this->user($alice), Permission::None, $this->user($mallory)),
            'rules' => fn () => $this->vault()->accessRules($this->item($item), $this->user($mallory)),
            'reveal' => fn () => $this->vault()->reveal($this->item($item), $this->user($mallory)),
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
                } catch (NoAccess) {
                    $this->addToAssertionCount(1);
                }
            }
        });
        self::assertSame(self::PASSWORD, $this->in(fn () => $this->vault()->reveal($this->item($item), $this->user($alice))->get('password')), 'the entity manager is still usable');
    }

    public function testPrincipalsOfAnotherTenantAreRefused(): void
    {
        $alice = $this->fixtures->user($this->tenant, 'alice', TenantRole::Manager);
        $item = $this->in(fn (): Item => $this->sharedItem($this->user($alice)));
        $mallory = $this->fixtures->user($this->fixtures->tenant('EVIL'), 'mallory');

        try {
            $this->in(fn () => $this->vault()->setAccess($this->item($item), $mallory, Permission::Read, $this->user($alice)));
            self::fail('A principal of another tenant must be refused.');
        } catch (\InvalidArgumentException) {
        }
        self::assertSame(self::PASSWORD, $this->in(fn () => $this->vault()->reveal($this->item($item), $this->user($alice))->get('password')));
    }

    public function testGroupSharesFollowMembershipLive(): void
    {
        [$alice, $bob, $carol] = [$this->fixtures->user($this->tenant, 'alice', TenantRole::Manager), $this->fixtures->user($this->tenant, 'bob'), $this->fixtures->user($this->tenant, 'carol')];
        $item = $this->in(function () use ($alice, $bob): Item {
            $groups = self::getContainer()->get(Groups::class);
            $ops = $groups->create('Ops');
            $groups->addMember($ops, $this->user($bob));
            $item = $this->sharedItem($this->user($alice));
            $this->vault()->setAccess($item->folder(), $ops, Permission::Read, $this->user($alice));

            return $item;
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

    public function testDeletingAGroupTakesItsRulesAndSharesOrIsRefused(): void
    {
        [$alice, $bob] = [$this->fixtures->user($this->tenant, 'alice', TenantRole::Manager), $this->fixtures->user($this->tenant, 'bob')];
        [$shared, $managed, $only] = $this->in(function () use ($alice, $bob): array {
            $groups = self::getContainer()->get(Groups::class);
            foreach (['Readers', 'Managers', 'Only'] as $name) {
                $groups->addMember($groups->create($name), $this->user($bob));
            }
            // Readers: read access to a folder alice manages.
            $shared = $this->sharedItem($this->user($alice));
            $this->vault()->setAccess($shared->folder(), $groups->find('Readers') ?? self::fail(), Permission::Read, $this->user($alice));
            // Managers: the only manager of a top-level folder.
            $managed = $this->sharedItem($this->user($alice), 'Infra');
            $this->vault()->setAccess($managed->folder(), $groups->find('Managers') ?? self::fail(), Permission::Manage, $this->user($alice));
            $this->vault()->setAccess($managed->folder(), $this->user($alice), null, $this->user($alice));
            // Only: the only rule that reaches an item.
            $only = $this->sharedItem($this->user($alice), 'Lonely');
            $this->vault()->setAccess($only, $groups->find('Only') ?? self::fail(), Permission::Read, $this->user($alice));

            return [$shared, $managed, $only];
        });
        $this->connection->delete('folder_acl', ['folder_id' => $only->folder()->id()]);

        foreach (['Managers' => GroupInUse::LAST_MANAGER, 'Only' => GroupInUse::ORPHAN] as $name => $reason) {
            try {
                $this->in(static fn () => self::getContainer()->get(Groups::class)->delete(self::getContainer()->get(Groups::class)->find($name) ?? self::fail()));
                self::fail($name.' must not be deleted.');
            } catch (GroupInUse $e) {
                self::assertSame($reason, $e->reason);
            }
            self::assertNotNull($this->in(static fn () => self::getContainer()->get(Groups::class)->find($name)), 'nothing changed');
        }
        foreach ([$managed, $only] as $item) {
            self::assertSame(self::PASSWORD, $this->in(fn () => $this->vault()->reveal($this->item($item), $this->user($bob))->get('password')), 'rules restored');
        }

        $readers = $this->in(static function (): string {
            $groups = self::getContainer()->get(Groups::class);
            $readers = $groups->find('Readers') ?? self::fail();
            $groups->delete($readers);

            return $readers->id();
        });
        self::assertEquals(0, $this->connection->fetchOne('SELECT COUNT(*) FROM folder_acl WHERE principal_id = ?', [$readers]));
        self::assertEquals(0, $this->connection->fetchOne('SELECT COUNT(*) FROM item_key_shares WHERE principal_id = ?', [$readers]));
        $this->assertNoAccess($shared, $bob);
        self::assertSame(self::PASSWORD, $this->in(fn () => $this->vault()->reveal($this->item($shared), $this->user($alice))->get('password')));
        self::assertContains('item.key_rotated', $this->auditActions());
        self::assertContains('group.deleted', $this->auditActions());
    }

    public function testTheLargestFieldIsStoredWhole(): void
    {
        $alice = $this->fixtures->user($this->tenant, 'alice');
        $notes = str_repeat('0123456789abcdef', SecretFields::MAX_VALUE_BYTES / 16);
        $item = $this->in(fn (): Item => $this->vault()->createItem(
            $this->vault()->personalRoot($this->user($alice)),
            ItemType::Note,
            new ItemMetadata('Big note'),
            new SecretFields(['notes' => $notes]),
            $this->user($alice),
        ));
        self::getContainer()->get(EntityManagerInterface::class)->clear();

        self::assertSame($notes, $this->in(fn () => $this->vault()->reveal($this->item($item), $this->user($alice))->get('notes')));
    }

    public function testAccessTakenAwayMeanwhileStopsTheWrite(): void
    {
        [$alice, $bob] = [$this->fixtures->user($this->tenant, 'alice', TenantRole::Manager), $this->fixtures->user($this->tenant, 'bob')];
        $item = $this->in(function () use ($alice, $bob): Item {
            $item = $this->sharedItem($this->user($alice));
            $this->vault()->setAccess($item->folder(), $this->user($bob), Permission::Write, $this->user($alice));

            return $item;
        });

        $this->in(function () use ($item, $bob): void {
            $managed = $this->item($item);
            $this->vault()->describe($managed, new ItemMetadata('Renamed'), $this->user($bob));
            // Another request lowers bob to read while this one still holds
            // the rules it loaded.
            $this->connection->update('folder_acl', ['level' => 'read'], ['folder_id' => $managed->folder()->id(), 'principal_id' => $bob->id()]);
            foreach ([
                fn () => $this->vault()->saveSecrets($managed, new SecretFields(['password' => 'new']), $this->user($bob)),
                fn () => $this->vault()->describe($managed, new ItemMetadata('Again'), $this->user($bob)),
            ] as $write) {
                try {
                    $write();
                    self::fail('The write must be refused.');
                } catch (NoAccess) {
                    $this->addToAssertionCount(1);
                }
            }
        });
        self::assertSame(1, $this->in(fn (): int => $this->item($item)->currentVersion()));
    }

    public function testAnEarlierVersionIsRestoredAsANewVersion(): void
    {
        [$alice, $bob] = [$this->fixtures->user($this->tenant, 'alice', TenantRole::Manager), $this->fixtures->user($this->tenant, 'bob')];
        $item = $this->in(function () use ($alice, $bob): Item {
            $item = $this->sharedItem($this->user($alice));
            $this->vault()->saveSecrets($item, new SecretFields(['password' => 'second']), $this->user($alice));
            $this->vault()->setAccess($item->folder(), $this->user($bob), Permission::Read, $this->user($alice));

            return $item;
        });

        $restored = $this->in(fn (): int => $this->vault()->restoreVersion($this->item($item), 1, $this->user($alice), 2)->version());
        self::assertSame(3, $restored);
        self::assertSame(self::PASSWORD, $this->in(fn () => $this->vault()->reveal($this->item($item), $this->user($alice))->get('password')));
        self::assertSame('second', $this->in(fn () => $this->vault()->reveal($this->item($item), $this->user($alice), 2)->get('password')), 'nothing is overwritten');
        self::assertContains('item.version_restored', $this->auditActions());

        foreach ([
            'current version' => [fn () => $this->vault()->restoreVersion($this->item($item), 3, $this->user($alice), 3), RuleViolation::NO_VERSION],
            'unknown version' => [fn () => $this->vault()->restoreVersion($this->item($item), 9, $this->user($alice), 3), RuleViolation::NO_VERSION],
            'stale form' => [fn () => $this->vault()->restoreVersion($this->item($item), 1, $this->user($alice), 2), RuleViolation::CHANGED],
        ] as $case => [$attempt, $reason]) {
            try {
                $this->in($attempt);
                self::fail($case);
            } catch (RuleViolation $e) {
                self::assertSame($reason, $e->reason, $case);
            }
        }
        try {
            $this->in(fn () => $this->vault()->restoreVersion($this->item($item), 1, $this->user($bob), 3));
            self::fail('read access does not restore');
        } catch (NoAccess) {
            $this->addToAssertionCount(1);
        }
        self::assertSame(3, $this->in(fn (): int => $this->item($item)->currentVersion()));
    }

    public function testFavouritesAndRecentItemsFollowAccess(): void
    {
        [$alice, $bob] = [$this->fixtures->user($this->tenant, 'alice', TenantRole::Manager), $this->fixtures->user($this->tenant, 'bob')];
        $item = $this->in(function () use ($alice, $bob): Item {
            $item = $this->sharedItem($this->user($alice));
            $this->vault()->setAccess($item->folder(), $this->user($bob), Permission::Read, $this->user($alice));
            $marks = self::getContainer()->get(\Keystead\Vault\ItemMarks::class);
            $marks->setFavorite($this->user($bob), $item, true);
            $marks->setFavorite($this->user($bob), $item, true);
            $marks->touch($this->user($bob), $item);

            return $item;
        });
        $browser = self::getContainer()->get(\Keystead\Vault\Browse\VaultBrowser::class);
        $marked = $this->in(fn (): array => $browser->marked($this->user($bob)));
        self::assertSame([$item->id()], array_map(static fn (Item $i): string => $i->id(), $marked['favorites']));
        self::assertSame([$item->id()], array_map(static fn (Item $i): string => $i->id(), $marked['recent']));
        self::assertEquals(1, $this->connection->fetchOne('SELECT COUNT(*) FROM item_marks WHERE item_id = ?', [$item->id()]), 'one row per user and item');

        // Access taken away: the marks stay, but list nothing.
        $this->in(fn () => $this->vault()->setAccess($this->item($item)->folder(), $this->user($bob), null, $this->user($alice)));
        self::assertSame(['favorites' => [], 'recent' => []], $this->in(fn (): array => $browser->marked($this->user($bob))));

        // Deleting the item deletes its marks.
        $this->in(fn () => $this->vault()->delete($this->item($item), $this->user($alice)));
        self::assertEquals(0, $this->connection->fetchOne('SELECT COUNT(*) FROM item_marks WHERE item_id = ?', [$item->id()]));
    }

    public function testAttachmentsAreEncryptedAndFollowTheCurrentAccess(): void
    {
        [$alice, $bob, $carol] = [$this->fixtures->user($this->tenant, 'alice', TenantRole::Manager), $this->fixtures->user($this->tenant, 'bob'), $this->fixtures->user($this->tenant, 'carol')];
        $content = random_bytes(3000);
        [$item, $attachmentId] = $this->in(function () use ($alice, $bob, $content): array {
            $item = $this->sharedItem($this->user($alice));
            $this->vault()->setAccess($item->folder(), $this->user($bob), Permission::Read, $this->user($alice));
            $attachment = $this->vault()->addAttachment($item, "../keys/\u{202E}server.pem", $content, $this->user($alice));

            return [$item, $attachment->id()];
        });

        // Nothing readable at rest.
        $stored = $this->connection->fetchOne('SELECT content FROM item_attachment_contents WHERE attachment_id = ?', [$attachmentId]);
        self::assertIsString($stored);
        self::assertStringNotContainsString(base64_encode(substr($content, 0, 30)), $stored);
        $storedName = $this->connection->fetchOne('SELECT name FROM item_attachments WHERE id = ?', [$attachmentId]);
        self::assertIsString($storedName);
        self::assertStringNotContainsString('server.pem', $storedName);

        $opened = $this->in(fn (): array => $this->vault()->openAttachment($this->item($item), $attachmentId, $this->user($bob)));
        self::assertSame('server.pem', $opened['name'], 'path and format characters removed');
        self::assertSame($content, $opened['content']);
        self::assertSame(['server.pem'], array_map(static fn (array $e): ?string => $e['name'], $this->in(fn (): array => $this->vault()->attachments($this->item($item), $this->user($bob)))));

        // Bob loses access: the data key is replaced and the file key re-wrapped.
        $this->in(fn () => $this->vault()->setAccess($this->item($item)->folder(), $this->user($bob), null, $this->user($alice)));
        self::assertEquals(2, $this->connection->fetchOne('SELECT data_key_version FROM item_attachments WHERE id = ?', [$attachmentId]));
        $this->assertNoAttachmentAccess($item, $attachmentId, $bob);
        // Carol, added afterwards, opens the earlier attachment.
        $this->in(fn () => $this->vault()->setAccess($this->item($item)->folder(), $this->user($carol), Permission::Read, $this->user($alice)));
        self::assertSame($content, $this->in(fn (): array => $this->vault()->openAttachment($this->item($item), $attachmentId, $this->user($carol)))['content']);
        foreach (['item.attachment_added', 'item.attachment_downloaded'] as $action) {
            self::assertContains($action, $this->auditActions());
        }

        // Read access cannot add or delete.
        foreach ([
            fn () => $this->vault()->addAttachment($this->item($item), 'x.txt', 'x', $this->user($carol)),
            fn () => $this->vault()->deleteAttachment($this->item($item), $attachmentId, $this->user($carol)),
        ] as $attempt) {
            try {
                $this->in($attempt);
                self::fail('read access must not change attachments');
            } catch (NoAccess) {
                $this->addToAssertionCount(1);
            }
        }

        $this->in(fn () => $this->vault()->deleteAttachment($this->item($item), $attachmentId, $this->user($alice)));
        self::assertEquals(0, $this->connection->fetchOne('SELECT COUNT(*) FROM item_attachment_contents WHERE attachment_id = ?', [$attachmentId]));
        self::assertContains('item.attachment_deleted', $this->auditActions());
    }

    public function testAttachmentLimits(): void
    {
        $alice = $this->fixtures->user($this->tenant, 'alice', TenantRole::Manager);
        $item = $this->in(fn (): Item => $this->sharedItem($this->user($alice)));
        $attempt = function (string $content) use ($item, $alice): ?string {
            try {
                $this->in(fn () => $this->vault()->addAttachment($this->item($item), 'f.bin', $content, $this->user($alice)));

                return null;
            } catch (RuleViolation $e) {
                return $e->reason;
            }
        };
        self::assertSame(RuleViolation::TOO_LARGE, $attempt(str_repeat('x', 4097)), 'test limit: 4096 bytes per file');
        self::assertNull($attempt(str_repeat('x', 4096)));
        self::assertNull($attempt(str_repeat('x', 4096)));
        self::assertSame(RuleViolation::QUOTA, $attempt(str_repeat('x', 4000)), 'test quota: 12000 bytes per tenant');
        self::assertNull($attempt(str_repeat('x', 100)));

        // Deleting the item deletes its attachments.
        $this->in(fn () => $this->vault()->delete($this->item($item), $this->user($alice)));
        self::assertEquals(0, $this->connection->fetchOne('SELECT COUNT(*) FROM item_attachments WHERE tenant_id = ?', [$this->tenant->id()->value]));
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
        [$alice, $bob] = [$this->fixtures->user($this->tenant, 'alice', TenantRole::Manager), $this->fixtures->user($this->tenant, 'bob')];
        [$one, $two] = $this->in(function () use ($alice): array {
            $one = $this->sharedItem($this->user($alice));

            return [$one, $this->vault()->createItem($one->folder(), ItemType::Note, new ItemMetadata('Other'), new SecretFields(['password' => 'other-secret']), $this->user($alice))];
        });
        $this->in(fn () => $this->vault()->setAccess($this->item($one), $this->user($bob), Permission::Read, $this->user($alice)));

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

        // Alice's share relabelled as Bob's: bound to Alice, it does not open
        // for Bob, even with an ACL entry that lets him try.
        $this->insertAcl('item', $two->id(), $bob->id(), Permission::Read);
        $this->connection->executeStatement('DELETE FROM item_key_shares WHERE item_id = ? AND principal_id = ?', [$two->id(), $bob->id()]);
        $this->connection->executeStatement('UPDATE item_key_shares SET principal_id = ? WHERE item_id = ? AND principal_id = ?', [$bob->id(), $two->id(), $alice->id()]);
        $this->expectException(\Keystead\Crypto\DecryptionFailed::class);
        $this->in(fn () => $this->vault()->reveal($this->item($two), $this->user($bob)));
    }

    public function testFolderRulesAreInheritedNearestFirstAndDenyWins(): void
    {
        $alice = $this->fixtures->user($this->tenant, 'alice', TenantRole::Manager);
        [$bob, $carol, $dave] = [$this->fixtures->user($this->tenant, 'bob'), $this->fixtures->user($this->tenant, 'carol'), $this->fixtures->user($this->tenant, 'dave')];
        $eve = $this->fixtures->user($this->tenant, 'eve', TenantRole::ReadOnly);
        $item = $this->in(function () use ($alice, $bob, $carol, $dave, $eve): Item {
            $groups = self::getContainer()->get(Groups::class);
            $ops = $groups->create('Ops');
            $groups->addMember($ops, $this->user($bob));
            $groups->addMember($ops, $this->user($carol));
            $auditors = $groups->create('Auditors');
            $groups->addMember($auditors, $this->user($dave));

            $team = $this->vault()->createFolder('Team', null, $this->user($alice));
            $servers = $this->vault()->createFolder('Servers', $team, $this->user($alice));
            $this->vault()->setAccess($team, $ops, Permission::Write, $this->user($alice));
            $this->vault()->setAccess($team, $auditors, Permission::Read, $this->user($alice));
            $this->vault()->setAccess($team, $this->user($eve), Permission::Write, $this->user($alice));
            $this->vault()->setAccess($servers, $this->user($carol), Permission::None, $this->user($alice));

            return $this->createItem($this->user($alice), $servers);
        });

        $this->in(function () use ($item, $bob, $dave, $eve): void {
            $this->vault()->saveSecrets($this->item($item), new SecretFields(['password' => 'by-bob']), $this->user($bob));
            self::assertSame('by-bob', $this->vault()->reveal($this->item($item), $this->user($dave))->get('password'), 'inherited read');
            self::assertSame('by-bob', $this->vault()->reveal($this->item($item), $this->user($eve))->get('password'), 'read-only users read');
            self::assertSame(Permission::Read, $this->vault()->permission($this->item($item), $this->user($eve)), 'read-only caps write');
        });
        foreach ([
            'auditors only read' => fn () => $this->vault()->saveSecrets($this->item($item), new SecretFields(['password' => 'x']), $this->user($dave)),
            'read-only cannot write' => fn () => $this->vault()->saveSecrets($this->item($item), new SecretFields(['password' => 'x']), $this->user($eve)),
            'write is not manage' => fn () => $this->vault()->delete($this->item($item), $this->user($bob)),
            'nearer deny beats the group grant' => fn () => $this->vault()->reveal($this->item($item), $this->user($carol)),
        ] as $case => $call) {
            try {
                $this->in($call);
                self::fail($case);
            } catch (NoAccess) {
                $this->addToAssertionCount(1);
            }
        }
        self::assertContains('folder.access_changed', $this->auditActions());
    }

    public function testManagersChangeRulesAndTheLastManagerStays(): void
    {
        [$alice, $bob, $carol] = [$this->fixtures->user($this->tenant, 'alice', TenantRole::Manager), $this->fixtures->user($this->tenant, 'bob'), $this->fixtures->user($this->tenant, 'carol')];
        $item = $this->in(fn (): Item => $this->sharedItem($this->user($alice)));

        $this->in(function () use ($item, $alice, $bob, $carol): void {
            $team = $this->item($item)->folder();
            try {
                $this->vault()->setAccess($team, $this->user($alice), Permission::Write, $this->user($alice));
                self::fail('The last manager must stay.');
            } catch (\InvalidArgumentException) {
            }
            $this->vault()->setAccess($team, $this->user($bob), Permission::Write, $this->user($alice));
            try {
                $this->vault()->setAccess($team, $this->user($carol), Permission::Read, $this->user($bob));
                self::fail('Write does not allow changing rules.');
            } catch (NoAccess) {
            }
            $this->vault()->setAccess($team, $this->user($bob), Permission::Manage, $this->user($alice));
            $this->vault()->setAccess($team, $this->user($alice), null, $this->user($bob));
            self::assertSame([$bob->id()], array_map(static fn ($e): string => $e->principalId(), $this->vault()->accessRules($team, $this->user($bob))));
            try {
                $this->vault()->setAccess($this->vault()->personalRoot($this->user($bob)), $this->user($carol), Permission::Read, $this->user($bob));
                self::fail('Personal folders take no rules.');
            } catch (\InvalidArgumentException) {
            }
        });
        $this->assertNoAccess($item, $alice);
    }

    public function testMovingAFolderRenewsTheKeyShares(): void
    {
        [$alice, $bob] = [$this->fixtures->user($this->tenant, 'alice', TenantRole::Manager), $this->fixtures->user($this->tenant, 'bob')];
        $item = $this->in(function () use ($alice, $bob): Item {
            $team = $this->vault()->createFolder('Team', null, $this->user($alice));
            $this->vault()->setAccess($team, $this->user($bob), Permission::Read, $this->user($alice));
            $servers = $this->vault()->createFolder('Servers', $team, $this->user($alice));

            return $this->createItem($this->user($alice), $servers);
        });
        self::assertSame(self::PASSWORD, $this->in(fn () => $this->vault()->reveal($this->item($item), $this->user($bob))->get('password')));

        $this->in(function () use ($item, $alice): void {
            $vault = $this->vault();
            $vault->moveFolder($this->item($item)->folder(), $vault->createFolder('Private team', null, $this->user($alice)), $this->user($alice));
        });
        $this->assertNoAccess($item, $bob);
        self::assertEquals(0, $this->connection->fetchOne('SELECT COUNT(*) FROM item_key_shares WHERE item_id = ? AND principal_id = ?', [$item->id(), $bob->id()]), 'no share left for bob');
        self::assertSame(2, $this->in(fn (): int => $this->item($item)->dataKeyVersion()));
    }

    public function testAdministratorVisibilityCoversPersonalItems(): void
    {
        $root = $this->fixtures->user($this->tenant, 'root', TenantRole::TenantAdmin);
        $alice = $this->fixtures->user($this->tenant, 'alice');
        $item = $this->in(fn (): Item => $this->createItem($this->user($alice)));
        $this->assertNoAccess($item, $root);

        $lifecycle = self::getContainer()->get(TenantLifecycle::class);
        $lifecycle->changeAdminVisibility($this->tenant(), \Keystead\Tenancy\Domain\AdminVisibility::Allow);
        $this->runQueuedReseals();
        self::assertSame(self::PASSWORD, $this->in(fn () => $this->vault()->reveal($this->item($item), $this->user($root))->get('password')));
        self::assertSame(Permission::Read, $this->in(fn (): Permission => $this->vault()->permission($this->item($item), $this->user($root))), 'read, not more');

        $lifecycle->changeAdminVisibility($this->tenant(), \Keystead\Tenancy\Domain\AdminVisibility::Deny);
        $this->runQueuedReseals();
        $this->assertNoAccess($item, $root);
        self::assertSame(self::PASSWORD, $this->in(fn () => $this->vault()->reveal($this->item($item), $this->user($alice))->get('password')), 'the owner keeps access');
    }

    public function testASubfolderMovedToTheTopStaysReadableAndManaged(): void
    {
        $alice = $this->fixtures->user($this->tenant, 'alice', TenantRole::Manager);
        $item = $this->in(function () use ($alice): Item {
            $team = $this->vault()->createFolder('Team', null, $this->user($alice));

            return $this->createItem($this->user($alice), $this->vault()->createFolder('Servers', $team, $this->user($alice)));
        });
        $this->in(function () use ($item, $alice): void {
            $servers = $this->item($item)->folder();
            $this->vault()->moveFolder($servers, null, $this->user($alice));
            self::assertSame(Permission::Manage, $this->vault()->permission($this->item($item), $this->user($alice)), 'the mover manages the new top-level folder');
            self::assertSame(self::PASSWORD, $this->vault()->reveal($this->item($item), $this->user($alice))->get('password'));
        });
    }

    public function testNoChangeLeavesAnItemThatNobodyCanDecrypt(): void
    {
        [$alice, $carol] = [$this->fixtures->user($this->tenant, 'alice', TenantRole::Manager), $this->fixtures->user($this->tenant, 'carol')];
        $item = $this->in(function () use ($alice, $carol): Item {
            $item = $this->sharedItem($this->user($alice));
            $this->vault()->setAccess($item, $this->user($carol), Permission::Manage, $this->user($alice));

            return $item;
        });
        // The folder's rules vanish (as if their principals had been deleted):
        // carol, through the item's own rule, is the last one who can read it.
        $this->connection->executeStatement('DELETE FROM folder_acl WHERE tenant_id = ?', [$this->tenant->id()->value]);
        $shares = $this->connection->fetchOne('SELECT COUNT(*) FROM item_key_shares WHERE item_id = ?', [$item->id()]);

        try {
            $this->in(fn () => $this->vault()->setAccess($this->item($item), $this->user($carol), null, $this->user($carol)));
            self::fail('Removing the last reader must be refused.');
        } catch (\InvalidArgumentException) {
        }
        self::assertSame(self::PASSWORD, $this->in(fn () => $this->vault()->reveal($this->item($item), $this->user($carol))->get('password')), 'rule restored, entity manager usable');
        self::assertContains('item.access_change_refused', $this->auditActions());

        // A re-seal with nobody left changes nothing and reports the item.
        $this->connection->executeStatement('DELETE FROM item_acl WHERE tenant_id = ?', [$this->tenant->id()->value]);
        $result = $this->in(fn (): array => $this->vault()->resealAll());
        self::assertSame([$item->id()], $result['refused']);
        self::assertSame($shares, $this->connection->fetchOne('SELECT COUNT(*) FROM item_key_shares WHERE item_id = ?', [$item->id()]), 'shares kept, not sealed to nobody');
        self::assertContains('vault.resealed', $this->auditActions());
    }

    public function testFoldersNestOnlySoDeepAndTheAdministratorGroupTakesNoRules(): void
    {
        $alice = $this->fixtures->user($this->tenant, 'alice', TenantRole::Manager);
        $this->in(function () use ($alice): void {
            $level = $this->vault()->createFolder('Top', null, $this->user($alice));
            for ($i = 1; $i <= Vault::MAX_DEPTH; ++$i) {
                $level = $this->vault()->createFolder('L'.$i, $level, $this->user($alice));
            }
            try {
                $this->vault()->createFolder('Too deep', $level, $this->user($alice));
                self::fail('Folders must not nest deeper than the limit.');
            } catch (\InvalidArgumentException) {
            }
            $other = $this->vault()->createFolder('Other', null, $this->user($alice));
            $top = $this->vault()->subfolders(null)[1] ?? self::fail('top folder missing');
            self::assertSame('Top', $top->name());
            try {
                $this->vault()->moveFolder($top, $other, $this->user($alice));
                self::fail('Moving must respect the limit too.');
            } catch (\InvalidArgumentException) {
            }

            $administrators = self::getContainer()->get(\Keystead\Identity\Group\AdministratorGroup::class)->get();
            try {
                $this->vault()->setAccess($other, $administrators, Permission::Read, $this->user($alice));
                self::fail('The administrator group takes no rules.');
            } catch (\InvalidArgumentException) {
            }
        });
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
        $alice = $this->fixtures->user($this->tenant, 'alice', TenantRole::Manager);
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

        $bob = $this->fixtures->user($this->tenant, 'bob', TenantRole::Manager);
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
        foreach (['folders', 'items', 'item_versions', 'item_fields', 'item_key_shares', 'folder_acl', 'item_acl'] as $table) {
            self::assertEquals(0, $this->connection->fetchOne('SELECT COUNT(*) FROM '.$table.' WHERE tenant_id = ?', [$this->tenant->id()->value]), $table);
        }
    }

    private function createItem(TenantUser $author, ?Folder $folder = null, string $title = 'Mail server'): Item
    {
        return $this->vault()->createItem(
            $folder ?? $this->vault()->personalRoot($author),
            ItemType::Login,
            new ItemMetadata($title, 'postmaster', 'https://mail.example.com', ['mail', 'infra']),
            new SecretFields(['password' => self::PASSWORD, 'notes' => 'rack 4']),
            $author,
        );
    }

    /**
     * An item in a new top-level shared folder that $manager manages.
     */
    private function sharedItem(TenantUser $manager, string $folder = 'Team'): Item
    {
        return $this->createItem($manager, $this->vault()->createFolder($folder, null, $manager));
    }

    /**
     * Writes an ACL row directly, bypassing the vault (and so its key shares).
     */
    private function insertAcl(string $kind, string $targetId, string $userId, Permission $level): void
    {
        $this->connection->insert($kind.'_acl', [
            'id' => \Symfony\Component\Uid\Uuid::v7()->toRfc4122(),
            'tenant_id' => $this->tenant->id()->value,
            $kind.'_id' => $targetId,
            'principal_type' => 'user',
            'principal_id' => $userId,
            'level' => $level->value,
            'updated_at' => '2026-12-20 12:00:00',
        ]);
    }

    /**
     * Handles the queued ResealVault messages the way the worker does:
     * received, in the tenant of their stamp.
     */
    private function runQueuedReseals(): void
    {
        $transport = self::getContainer()->get('messenger.transport.async');
        self::assertInstanceOf(\Symfony\Component\Messenger\Transport\InMemory\InMemoryTransport::class, $transport);
        $queued = array_filter($transport->getSent(), static fn ($e): bool => $e->getMessage() instanceof \Keystead\Vault\Message\ResealVault);
        self::assertNotEmpty($queued, 'changing the visibility queues a reseal');
        $transport->reset();
        foreach ($queued as $envelope) {
            self::assertSame($this->tenant->id()->value, $envelope->last(\Keystead\Tenancy\Messenger\TenantStamp::class)?->tenantId);
            self::getContainer()->get(\Symfony\Component\Messenger\MessageBusInterface::class)->dispatch($envelope->with(new \Symfony\Component\Messenger\Stamp\ReceivedStamp('async')));
        }
    }

    private function tenant(): Tenant
    {
        return self::getContainer()->get(TenantRepository::class)->findFresh($this->tenant->id()) ?? self::fail('tenant missing');
    }

    private function assertNoAttachmentAccess(Item $item, string $attachmentId, TenantUser $user): void
    {
        try {
            $this->in(fn () => $this->vault()->openAttachment($this->item($item), $attachmentId, $user));
            self::fail($user->username().' must not open the attachment.');
        } catch (NoAccess) {
            $this->addToAssertionCount(1);
        }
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
