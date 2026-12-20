<?php

declare(strict_types=1);

namespace Keystead\Tests\Integration\Vault;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Access\AccessControlService;
use Keystead\Access\Permission;
use Keystead\Identity\Account\TenantRole;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Group\Group;
use Keystead\Identity\Group\Groups;
use Keystead\Identity\Principal\PrincipalType;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\AdminVisibility;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tenancy\TenantDataEraser;
use Keystead\Tenancy\TenantLifecycle;
use Keystead\Tenancy\TenantRepository;
use Keystead\Tests\Support\AccountFixtures;
use Keystead\Vault\Acl\AclPaths;
use Keystead\Vault\Acl\EffectivePermissions;
use Keystead\Vault\Acl\PermissionMap;
use Keystead\Vault\Domain\Folder;
use Keystead\Vault\Domain\FolderAclEntry;
use Keystead\Vault\Domain\Item;
use Keystead\Vault\Domain\ItemAclEntry;
use Keystead\Vault\Domain\ItemMetadata;
use Keystead\Vault\Domain\ItemType;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group as TestGroup;
use Random\Engine\Mt19937;
use Random\Randomizer;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;

/**
 * The set-based permissions must equal the per-object decision of
 * AccessControlService for every folder and item, on random trees with
 * random rules (users, groups, deny, read-only, personal trees,
 * administrator visibility).
 */
#[CoversClass(EffectivePermissions::class)]
#[CoversClass(PermissionMap::class)]
#[CoversClass(AccessControlService::class)]
#[TestGroup('database')]
final class EffectivePermissionsTest extends KernelTestCase
{
    private const array LEVELS = [Permission::None, Permission::Read, Permission::Write, Permission::Manage];

    private AccountFixtures $fixtures;
    private Tenant $tenant;
    private TenantContext $context;
    private Randomizer $random;

    protected function setUp(): void
    {
        self::bootKernel();
        $this->fixtures = new AccountFixtures(self::getContainer());
        $this->tenant = $this->fixtures->tenant('EFFPERM');
        $this->context = self::getContainer()->get(TenantContext::class);
        $this->random = new Randomizer(new Mt19937(1));
    }

    protected function tearDown(): void
    {
        $this->context->clear();
        self::getContainer()->get(TenantDataEraser::class)->erase($this->tenant->id());
        $this->fixtures->cleanUp();
        parent::tearDown();
    }

    public function testMatchesThePerObjectDecisionOnRandomTrees(): void
    {
        $users = [
            $this->fixtures->user($this->tenant, 'alice', TenantRole::Manager),
            $this->fixtures->user($this->tenant, 'bob'),
            $this->fixtures->user($this->tenant, 'carol', TenantRole::ReadOnly),
            $this->fixtures->user($this->tenant, 'root', TenantRole::TenantAdmin),
        ];
        $ids = array_map(static fn (TenantUser $u): string => $u->id(), $users);

        foreach ([11, 23, 37] as $round => $seed) {
            $this->random = new Randomizer(new Mt19937($seed));
            $this->context->runAs($this->tenant->id(), function () use ($ids, $round): void {
                $this->buildRandomVault($ids, 'r'.$round);
            });
            foreach ([AdminVisibility::Deny, AdminVisibility::Allow] as $visibility) {
                $tenant = self::getContainer()->get(TenantRepository::class)->findFresh($this->tenant->id()) ?? self::fail('tenant missing');
                self::getContainer()->get(TenantLifecycle::class)->changeAdminVisibility($tenant, $visibility);
                $this->context->runAs($this->tenant->id(), function () use ($ids, $visibility): void {
                    foreach ($ids as $id) {
                        $this->assertSameAsPerObject($id, $visibility->value);
                    }
                });
            }
        }
    }

    public function testDisabledUsersGetNothing(): void
    {
        $alice = $this->fixtures->user($this->tenant, 'alice', TenantRole::Manager);
        $this->context->runAs($this->tenant->id(), function () use ($alice): void {
            $this->buildRandomVault([$alice->id()], 'x');
            $em = self::getContainer()->get(EntityManagerInterface::class);
            $user = $em->find(TenantUser::class, $alice->id());
            self::assertInstanceOf(TenantUser::class, $user);
            self::assertNotSame([], self::getContainer()->get(EffectivePermissions::class)->for($user)->readableFolderIds(), 'the owner reads the personal tree');
            $user->disable();
            $map = self::getContainer()->get(EffectivePermissions::class)->for($user);
            self::assertSame([], $map->readableFolderIds());
            self::assertSame([], $map->readableItemsWithOwnEntries());
        });
    }

    /**
     * @param list<string> $userIds
     */
    private function buildRandomVault(array $userIds, string $prefix): void
    {
        $em = self::getContainer()->get(EntityManagerInterface::class);
        $now = new \DateTimeImmutable();
        $users = array_map(static fn (string $id): TenantUser => $em->find(TenantUser::class, $id) ?? self::fail('user missing'), $userIds);
        $groupService = self::getContainer()->get(Groups::class);
        /** @var list<Group> $groups */
        $groups = [];
        foreach (['a', 'b'] as $name) {
            $group = $groupService->create($prefix.'-group-'.$name);
            foreach ($users as $user) {
                if (1 === $this->random->getInt(0, 1)) {
                    $groupService->addMember($group, $user);
                }
            }
            $groups[] = $group;
        }
        $principals = [...array_map(static fn (TenantUser $u): array => [PrincipalType::User, $u->id()], $users), ...array_map(static fn (Group $g): array => [PrincipalType::Group, $g->id()], $groups)];

        // Shared trees plus a personal tree of the first user.
        $folders = [];
        for ($i = 0; $i < 20; ++$i) {
            $parent = [] === $folders || 0 === $this->random->getInt(0, 4) ? null : $this->pick($folders);
            $owner = null === $parent && 0 === $i ? $this->pick($users, 0) : null;
            $folder = new Folder($this->tenant->id(), $prefix.'-f'.$i, $parent, $owner, $now);
            $em->persist($folder);
            $folders[] = $folder;
        }
        $items = [];
        for ($i = 0; $i < 40; ++$i) {
            $item = new Item($this->tenant->id(), $this->pick($folders), ItemType::Login, new ItemMetadata($prefix.'-item'.$i), $now);
            $em->persist($item);
            $items[] = $item;
        }
        $em->flush();
        // ACL rows straight into the tables: the decision is under test, not the key shares.
        $taken = [];
        for ($i = 0; $i < 50; ++$i) {
            [$type, $principal] = $this->pick($principals);
            $level = self::LEVELS[$this->random->getInt(0, 3)];
            if ($this->random->getInt(0, 2) > 0) {
                $target = $this->pick($folders);
                $key = 'f'.$target->id().$type->value.$principal;
                if (!isset($taken[$key])) {
                    $em->persist(new FolderAclEntry($target, $type, $principal, $level, $now));
                }
            } else {
                $target = $this->pick($items);
                $key = 'i'.$target->id().$type->value.$principal;
                if (!isset($taken[$key])) {
                    $em->persist(new ItemAclEntry($target, $type, $principal, $level, $now));
                }
            }
            $taken[$key] = true;
        }
        $em->flush();
        $em->clear();
    }

    /**
     * @template T
     *
     * @param list<T> $list
     *
     * @return T
     */
    private function pick(array $list, ?int $index = null): mixed
    {
        $index ??= $this->random->getInt(0, \count($list) - 1);
        self::assertArrayHasKey($index, $list);

        return $list[$index];
    }

    private function assertSameAsPerObject(string $userId, string $label): void
    {
        $em = self::getContainer()->get(EntityManagerInterface::class);
        $em->clear();
        // The debug profiler keeps every query; thousands of them here.
        self::getContainer()->get('doctrine.debug_data_holder')->reset();
        $user = $em->find(TenantUser::class, $userId) ?? self::fail('user missing');
        $access = self::getContainer()->get(AccessControlService::class);
        $paths = self::getContainer()->get(AclPaths::class);
        $map = self::getContainer()->get(EffectivePermissions::class)->for($user);

        /** @var list<Folder> $folders */
        $folders = $em->getRepository(Folder::class)->findAll();
        $folderPermissions = [];
        foreach ($folders as $folder) {
            $expected = $access->permission($user, $paths->forFolder($folder));
            $folderPermissions[$folder->id()] = $expected;
            self::assertSame($expected, $map->folder($folder->id()), \sprintf('%s, %s: folder %s', $user->username(), $label, $folder->name()));
        }
        $readableItemFolders = [];
        foreach ($em->getRepository(Item::class)->findAll() as $item) {
            $expected = $access->permission($user, $paths->forItem($item));
            self::assertSame($expected, $map->item($item->id(), $item->folder()->id()), \sprintf('%s, %s: item %s', $user->username(), $label, $item->metadata()->title));
            if ($expected->atLeast(Permission::Read)) {
                $readableItemFolders[$item->folder()->id()] = true;
            }
        }
        // Visibility: readable, holding a readable item, or above a visible folder.
        $children = [];
        foreach ($folders as $folder) {
            $children[$folder->parentId() ?? ''][] = $folder->id();
        }
        $visible = static function (string $id) use (&$visible, $children, $folderPermissions, $readableItemFolders): bool {
            if (($folderPermissions[$id] ?? Permission::None)->atLeast(Permission::Read) || isset($readableItemFolders[$id])) {
                return true;
            }
            foreach ($children[$id] ?? [] as $child) {
                if ($visible($child)) {
                    return true;
                }
            }

            return false;
        };
        foreach ($folders as $folder) {
            self::assertSame($visible($folder->id()), $map->isVisible($folder->id()), \sprintf('%s, %s: visibility of %s', $user->username(), $label, $folder->name()));
        }
    }
}
