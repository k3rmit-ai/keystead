<?php

declare(strict_types=1);

namespace Keystead\Tests\Integration\Identity;

use Doctrine\DBAL\Connection;
use Doctrine\ORM\EntityManagerInterface;
use Keystead\Crypto\AssociatedData;
use Keystead\Crypto\Box\SealedBox;
use Keystead\Crypto\DecryptionFailed;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Group\Group;
use Keystead\Identity\Group\GroupExists;
use Keystead\Identity\Group\GroupMembership;
use Keystead\Identity\Group\Groups;
use Keystead\Identity\Principal\PrincipalKey;
use Keystead\Identity\Principal\PrincipalKeys;
use Keystead\Identity\Principal\PrincipalKeysRotation;
use Keystead\Identity\Principal\PrincipalType;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Context\TenantContextViolation;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tenancy\Key\TenantKeyRotation;
use Keystead\Tests\Support\AccountFixtures;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group as TestGroup;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;

#[CoversClass(Groups::class)]
#[CoversClass(Group::class)]
#[CoversClass(GroupMembership::class)]
#[CoversClass(PrincipalKeys::class)]
#[CoversClass(PrincipalKey::class)]
#[CoversClass(PrincipalKeysRotation::class)]
#[TestGroup('database')]
final class GroupsAndPrincipalKeysTest extends KernelTestCase
{
    private AccountFixtures $fixtures;
    private TenantContext $context;
    private Connection $connection;

    protected function setUp(): void
    {
        self::bootKernel();
        $this->fixtures = new AccountFixtures(self::getContainer());
        $this->context = self::getContainer()->get(TenantContext::class);
        $this->connection = self::getContainer()->get(Connection::class);
    }

    protected function tearDown(): void
    {
        $this->context->clear();
        $this->fixtures->cleanUp();
        parent::tearDown();
    }

    public function testGroupLifecycleIsAudited(): void
    {
        $tenant = $this->fixtures->tenant();
        $alice = $this->fixtures->user($tenant, 'alice');
        $bob = $this->fixtures->user($tenant, 'bob');

        $this->in($tenant, function () use ($alice, $bob): void {
            $groups = $this->groupService();
            $group = $groups->create('IT Operations', 'Servers');
            self::assertNotNull($this->keys()->find(PrincipalType::Group, $group->id()), 'groups get a key pair');
            self::assertSame($group->id(), $groups->find('it operations')?->id());

            self::assertTrue($groups->addMember($group, $this->user($alice)));
            self::assertFalse($groups->addMember($group, $this->user($alice)));
            self::assertTrue($groups->addMember($group, $this->user($bob)));
            self::assertSame(['alice', 'bob'], array_map(static fn (TenantUser $u): string => $u->username(), $groups->members($group)));
            self::assertSame(['IT Operations'], array_map(static fn (Group $g): string => $g->name(), $groups->groupsOf($this->user($alice))));

            self::assertTrue($groups->removeMember($group, $this->user($bob)));
            self::assertFalse($groups->removeMember($group, $this->user($bob)));

            $groups->delete($group);
            self::assertNull($groups->find('IT Operations'));
            self::assertNull($this->keys()->find(PrincipalType::Group, $group->id()));
        });

        self::assertSame(['group.created', 'group.member_added', 'group.member_added', 'group.member_removed', 'group.deleted'], array_values(array_filter(
            $this->connection->fetchFirstColumn("SELECT action FROM audit_events WHERE tenant_id = ? AND action LIKE 'group.%' ORDER BY sequence", [$tenant->id()->value]),
            \is_string(...),
        )));
        self::assertEquals(0, $this->connection->fetchOne('SELECT COUNT(*) FROM group_members WHERE tenant_id = ?', [$tenant->id()->value]));
    }

    public function testLocalGroupsAreRenamedAndDescribed(): void
    {
        $tenant = $this->fixtures->tenant();
        $this->in($tenant, function (): void {
            $groups = $this->groupService();
            $group = $groups->create('Finance', 'Money');
            $groups->create('Legal');

            self::assertFalse($groups->update($group, ' Finance ', 'Money'), 'unchanged');
            self::assertTrue($groups->update($group, 'Accounting', 'Money'));
            self::assertTrue($groups->update($group, 'Accounting', 'Books and money'));
            self::assertSame('Books and money', $group->description());
            self::assertSame($group->id(), $groups->find('accounting')?->id());

            foreach (['LEGAL', 'Keystead administrators'] as $taken) {
                try {
                    $groups->update($group, $taken, '');
                    self::fail('A taken name was accepted.');
                } catch (GroupExists) {
                }
            }
            try {
                $groups->update($group, 'Valid', str_repeat('x', Group::MAX_DESCRIPTION_LENGTH + 1));
                self::fail('A long description was accepted.');
            } catch (\InvalidArgumentException) {
            }
            self::assertSame('Accounting', $group->name(), 'a refused update changes nothing');

            $mirrored = $groups->create('Domain Users', '', \Keystead\Identity\Group\GroupSource::Directory);
            try {
                $groups->update($mirrored, 'Renamed', '');
                self::fail('A directory group was changed.');
            } catch (\LogicException) {
            }
        });

        self::assertSame(['group.renamed', 'group.described'], array_values(array_filter(
            $this->connection->fetchFirstColumn("SELECT action FROM audit_events WHERE tenant_id = ? AND action IN ('group.renamed', 'group.described') ORDER BY sequence", [$tenant->id()->value]),
            \is_string(...),
        )));
    }

    public function testGroupNamesAreUniquePerTenantOnly(): void
    {
        [$a, $b] = [$this->fixtures->tenant(), $this->fixtures->tenant()];
        $this->in($a, fn () => $this->groupService()->create('Finance'));
        $this->in($b, fn () => $this->groupService()->create('Finance'));

        $this->expectException(GroupExists::class);
        $this->in($a, fn () => $this->groupService()->create('FINANCE'));
    }

    public function testMembershipAcrossTenantsIsRefused(): void
    {
        [$a, $b] = [$this->fixtures->tenant(), $this->fixtures->tenant()];
        $group = $this->in($a, fn () => $this->groupService()->create('Finance'));
        $foreignUser = $this->fixtures->user($b, 'mallory');

        $this->expectException(\InvalidArgumentException::class);
        new GroupMembership($group, $foreignUser, new \DateTimeImmutable());
    }

    public function testForeignUserReferenceIsRefusedByTheWriteGuard(): void
    {
        [$a, $b] = [$this->fixtures->tenant(), $this->fixtures->tenant()];
        $mallory = $this->fixtures->user($b, 'mallory');

        $this->expectException(TenantContextViolation::class);
        $this->in($a, function () use ($mallory): void {
            $group = $this->groupService()->create('Finance');
            $em = self::getContainer()->get(EntityManagerInterface::class);
            // Bypass the constructor check: the ORM guard must still refuse it.
            $membership = new \ReflectionClass(GroupMembership::class)->newInstanceWithoutConstructor();
            foreach (['id' => 'x-'.bin2hex(random_bytes(4)), 'tenantId' => $group->tenantId()->value, 'group' => $group, 'user' => $em->getReference(TenantUser::class, $mallory->id()), 'addedAt' => new \DateTimeImmutable()] as $property => $value) {
                new \ReflectionProperty(GroupMembership::class, $property)->setValue($membership, $value);
            }
            $em->persist($membership);
            $em->flush();
        });
    }

    public function testPrincipalKeysSealAndOpenAndAreBoundToTheirPrincipal(): void
    {
        $tenant = $this->fixtures->tenant();
        $alice = $this->fixtures->user($tenant, 'alice');
        $bob = $this->fixtures->user($tenant, 'bob');
        $context = AssociatedData::of('test-share', ['item' => 'i1']);

        $this->in($tenant, function () use ($alice, $bob, $context): void {
            $box = SealedBox::seal($this->keys()->publicKeyOf($this->user($alice)), 'item key', $context);
            self::assertSame('item key', SealedBox::open($this->keys()->keyPairOf($this->user($alice)), $box, $context));
            $this->keys()->ensureFor($this->user($bob));
        });

        // Swap the stored private keys: each is bound to its principal.
        $rows = $this->connection->fetchAllKeyValue('SELECT principal_id, encrypted_private_key FROM principal_keys WHERE tenant_id = ?', [$tenant->id()->value]);
        $this->connection->update('principal_keys', ['encrypted_private_key' => $rows[$bob->id()] ?? ''], ['principal_id' => $alice->id()]);

        $this->expectException(DecryptionFailed::class);
        $this->in($tenant, fn () => $this->keys()->keyPairOf($this->user($alice)));
    }

    /**
     * A replaced public key (someone with database access wants future
     * shares sealed to their own key) is noticed before anything is sealed.
     */
    public function testReplacedPublicKeyIsNoticed(): void
    {
        $tenant = $this->fixtures->tenant();
        $alice = $this->fixtures->user($tenant, 'alice');
        $this->in($tenant, fn () => $this->keys()->ensureFor($this->user($alice)));
        $this->connection->update('principal_keys', ['public_key' => \Keystead\Crypto\Box\KeyPair::generate()->publicKey->encoded()], ['principal_id' => $alice->id()]);

        $this->expectException(DecryptionFailed::class);
        $this->in($tenant, fn () => $this->keys()->publicKeyOf($this->user($alice)));
    }

    public function testConcurrentCreationKeepsOneKey(): void
    {
        $tenant = $this->fixtures->tenant();
        $alice = $this->fixtures->user($tenant, 'alice');
        $first = $this->in($tenant, fn () => $this->keys()->ensureFor($this->user($alice)));
        // A second creator that did not see the first row: the unique index wins.
        $this->connection->delete('principal_keys', ['id' => $first->id()]);
        $this->connection->insert('principal_keys', ['id' => $first->id(), 'tenant_id' => $tenant->id()->value, 'principal_type' => 'user', 'principal_id' => $alice->id(),
            'public_key' => $first->publicKey(), 'encrypted_private_key' => $first->encryptedPrivateKey(), 'key_version' => $first->keyVersion(), 'created_at' => '2026-12-20 00:00:00']);

        $again = $this->in($tenant, fn () => $this->keys()->ensureFor($this->user($alice)));
        self::assertSame($first->publicKey(), $again->publicKey());
        self::assertEquals(1, $this->connection->fetchOne('SELECT COUNT(*) FROM principal_keys WHERE principal_id = ?', [$alice->id()]));
    }

    public function testKeysAreOnlyCreatedForPrincipalsOfTheCurrentTenant(): void
    {
        [$a, $b] = [$this->fixtures->tenant(), $this->fixtures->tenant()];
        $mallory = $this->fixtures->user($b, 'mallory');

        $this->expectException(\LogicException::class);
        $this->in($a, fn () => $this->keys()->ensureFor($mallory));
    }

    public function testADamagedKeyDoesNotStopTheRotationOfOthersButKeepsTheOldKey(): void
    {
        $tenant = $this->fixtures->tenant();
        $alice = $this->fixtures->user($tenant, 'alice');
        $bob = $this->fixtures->user($tenant, 'bob');
        $this->in($tenant, function () use ($alice, $bob): void {
            $this->keys()->ensureFor($this->user($alice));
            $this->keys()->ensureFor($this->user($bob));
        });
        $this->connection->update('principal_keys', ['encrypted_private_key' => 'AQAAAAEdamaged'], ['principal_id' => $bob->id()]);

        try {
            self::getContainer()->get(TenantKeyRotation::class)->rotate($tenant->id());
            self::fail('The rotation must not delete a key version that is still in use.');
        } catch (\RuntimeException $e) {
            self::assertStringContainsString('no progress', $e->getMessage());
        }
        self::assertEquals(2, $this->connection->fetchOne('SELECT key_version FROM principal_keys WHERE principal_id = ?', [$alice->id()]), 'the intact key was re-encrypted');
        self::assertEquals(2, $this->connection->fetchOne('SELECT COUNT(*) FROM tenant_keys WHERE tenant_id = ?', [$tenant->id()->value]), 'old key version kept');
    }

    public function testADamagedSecretOfAnotherKindDoesNotStopTheRotation(): void
    {
        $tenant = $this->fixtures->tenant();
        $alice = $this->fixtures->user($tenant, 'alice');
        $bob = $this->fixtures->user($tenant, 'bob');
        $this->in($tenant, function () use ($alice): void {
            $this->keys()->ensureFor($this->user($alice));
        });
        $this->connection->update('users', ['totp_secret' => 'AQAAAAEdamaged', 'totp_key_version' => 1], ['id' => $bob->id()]);

        try {
            self::getContainer()->get(TenantKeyRotation::class)->rotate($tenant->id());
            self::fail('The rotation must not delete a key version that is still in use.');
        } catch (\RuntimeException $e) {
            self::assertStringContainsString('UserTotpSecretsRotation made no progress', $e->getMessage());
        }
        self::assertEquals(2, $this->connection->fetchOne('SELECT key_version FROM principal_keys WHERE principal_id = ?', [$alice->id()]), 'the other secrets were re-encrypted');
        self::assertEquals(2, $this->connection->fetchOne('SELECT COUNT(*) FROM tenant_keys WHERE tenant_id = ?', [$tenant->id()->value]), 'old key version kept');
    }

    public function testDirectoryGroupsCannotBeChangedHere(): void
    {
        $tenant = $this->fixtures->tenant();
        $alice = $this->fixtures->user($tenant, 'alice');

        $this->expectException(\LogicException::class);
        $this->in($tenant, function () use ($alice): void {
            $group = $this->groupService()->create('Domain Admins', '', \Keystead\Identity\Group\GroupSource::Directory);
            $this->groupService()->addMember($group, $this->user($alice));
        });
    }

    public function testAccountsCreatedOnTheCommandLineGetAKeyPair(): void
    {
        $tenant = $this->fixtures->tenant();
        $tester = new \Symfony\Component\Console\Tester\CommandTester(new \Symfony\Bundle\FrameworkBundle\Console\Application(self::$kernel ?? self::bootKernel())->find('keystead:account:create'));
        $tester->setInputs([AccountFixtures::PASSWORD]);
        self::assertSame(0, $tester->execute(['login' => $tenant->prefix()->value.'\\carol', '--password-stdin' => true]));

        self::assertEquals(1, $this->connection->fetchOne("SELECT COUNT(*) FROM principal_keys k JOIN users u ON u.id = k.principal_id WHERE k.tenant_id = ? AND k.principal_type = 'user' AND u.username = 'carol'", [$tenant->id()->value]));
    }

    public function testTenantKeyRotationReencryptsPrincipalKeys(): void
    {
        $tenant = $this->fixtures->tenant();
        $alice = $this->fixtures->user($tenant, 'alice');
        $context = AssociatedData::of('test-share', ['item' => 'i1']);
        $box = $this->in($tenant, fn (): string => SealedBox::seal($this->keys()->publicKeyOf($this->user($alice)), 'item key', $context));

        $result = self::getContainer()->get(TenantKeyRotation::class)->rotate($tenant->id());

        self::assertSame([1], $result->deletedVersions);
        self::assertEquals(2, $this->connection->fetchOne('SELECT key_version FROM principal_keys WHERE principal_id = ?', [$alice->id()]));
        self::assertSame('item key', $this->in($tenant, fn (): string => SealedBox::open($this->keys()->keyPairOf($this->user($alice)), $box, $context)));
    }

    public function testDeletingATenantDeletesGroupsMembersAndKeys(): void
    {
        $tenant = $this->fixtures->tenant();
        $alice = $this->fixtures->user($tenant, 'alice');
        $this->in($tenant, function () use ($alice): void {
            $group = $this->groupService()->create('Finance');
            $this->groupService()->addMember($group, $this->user($alice));
        });

        $this->connection->delete('tenants', ['id' => $tenant->id()->value]);

        foreach (['user_groups', 'group_members', 'principal_keys'] as $table) {
            self::assertEquals(0, $this->connection->fetchOne('SELECT COUNT(*) FROM '.$table.' WHERE tenant_id = ?', [$tenant->id()->value]), $table);
        }
    }

    /**
     * @template T
     *
     * @param callable(): T $callback
     *
     * @return T
     */
    private function in(Tenant $tenant, callable $callback): mixed
    {
        return $this->context->runAs($tenant->id(), $callback);
    }

    private function user(TenantUser $user): TenantUser
    {
        $managed = self::getContainer()->get(EntityManagerInterface::class)->find(TenantUser::class, $user->id());
        self::assertInstanceOf(TenantUser::class, $managed);

        return $managed;
    }

    private function groupService(): Groups
    {
        return self::getContainer()->get(Groups::class);
    }

    private function keys(): PrincipalKeys
    {
        return self::getContainer()->get(PrincipalKeys::class);
    }
}
