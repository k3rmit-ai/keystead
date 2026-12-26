<?php

declare(strict_types=1);

namespace Keystead\Vault\Browse;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Access\AccessControlService;
use Keystead\Access\Permission;
use Keystead\Identity\Account\TenantUser;
use Keystead\Vault\Acl\AclPaths;
use Keystead\Vault\Acl\EffectivePermissions;
use Keystead\Vault\Acl\PermissionMap;
use Keystead\Vault\Domain\Folder;
use Keystead\Vault\Domain\Item;
use Keystead\Vault\ItemMarks;
use Keystead\Vault\Vault;

/**
 * What a user sees when browsing the vault (read only; every decision
 * comes from AccessControlService, ADR 0019).
 *
 * A folder is visible when the user may read it, or when something
 * readable lies below it: a deny on a top-level folder with an allow
 * further down still lets the user navigate there, without seeing the
 * items in between. Items are listed only with at least read.
 *
 * Visibility comes from one set-based snapshot per call
 * (EffectivePermissions, ADR 0021), never from a cache that could outlive
 * an ACL change.
 */
final readonly class VaultBrowser
{
    /** At most this many folders in the sidebar trees together; deeper ones stay reachable through their parents. */
    public const int TREE_LIMIT = 2000;

    public function __construct(
        private EntityManagerInterface $entityManager,
        private Vault $vault,
        private AccessControlService $access,
        private AclPaths $paths,
        private EffectivePermissions $permissions,
        private ItemMarks $marks,
    ) {
    }

    /**
     * The user's favourites and recently revealed items that the user may
     * still read (marks outlive access changes; access decides here).
     *
     * @return array{favorites: list<Item>, recent: list<Item>}
     */
    public function marked(TenantUser $user, ?PermissionMap $map = null): array
    {
        $map ??= $this->permissions->for($user);

        return ['favorites' => $this->readableItems($this->marks->favorites($user), $map), 'recent' => $this->readableItems($this->marks->recent($user), $map)];
    }

    /**
     * The user's personal root, the visible top-level shared folders and,
     * for administrators with visibility, the personal roots of others.
     */
    public function roots(TenantUser $user, ?PermissionMap $map = null): Roots
    {
        $personal = $this->vault->personalRoot($user);
        $map ??= $this->permissions->for($user);
        $shared = [];
        $others = [];
        foreach ($this->vault->subfolders(null) as $folder) {
            if ($folder->id() === $personal->id() || !$map->isVisible($folder->id())) {
                continue;
            }
            if (null === $folder->owner()) {
                $shared[] = $folder;
            } else {
                $others[] = $folder;
            }
        }

        return new Roots($personal, $shared, $others);
    }

    /**
     * The vault sidebar: recently used items and the folder trees, loaded
     * with one folder query and filtered through the same snapshot as the
     * page, so it never names a folder the user may not see.
     */
    public function sidebar(TenantUser $user, PermissionMap $map, ?Folder $current = null): Sidebar
    {
        $roots = $this->roots($user, $map);
        $marked = $this->marked($user, $map);

        /** @var array<string, list<array{id: string, name: string}>> $children */
        $children = [];
        $rows = $this->entityManager->createQuery(\sprintf('SELECT f.id, f.parentId, f.name FROM %s f ORDER BY f.name ASC, f.id ASC', Folder::class))->getArrayResult();
        foreach ($rows as $row) {
            if (!\is_array($row) || !\is_string($row['id'] ?? null) || !\is_string($row['name'] ?? null) || !\is_string($row['parentId'] ?? null)) {
                continue;
            }
            if ($map->isVisible($row['id'])) {
                $children[$row['parentId']][] = ['id' => $row['id'], 'name' => $row['name']];
            }
        }

        $budget = self::TREE_LIMIT;
        $personal = $this->node($roots->personal->id(), $roots->personal->name(), true, $children, $budget, 0);
        $shared = [];
        foreach ($roots->shared as $root) {
            $shared[] = $this->node($root->id(), $root->name(), false, $children, $budget, 0);
        }

        $open = [];
        for ($id = $current?->id(), $depth = 0; null !== $id && $depth <= Vault::MAX_DEPTH; $id = $map->parentOf($id), ++$depth) {
            $open[$id] = true;
        }

        return new Sidebar($marked['favorites'], $marked['recent'], $personal, $shared, $roots->others, $open, $current?->id(), $this->access->mayCreateTopLevelFolder($user));
    }

    /**
     * @param array<string, list<array{id: string, name: string}>> $children
     */
    private function node(string $id, string $name, bool $personalRoot, array $children, int &$budget, int $depth): FolderNode
    {
        --$budget;
        $nodes = [];
        $truncated = false;
        foreach ($children[$id] ?? [] as $child) {
            if ($budget <= 0 || $depth >= Vault::MAX_DEPTH) {
                $truncated = true;
                break;
            }
            $nodes[] = $this->node($child['id'], $child['name'], false, $children, $budget, $depth + 1);
        }

        return new FolderNode($id, $name, $personalRoot, $nodes, $truncated);
    }

    /**
     * @param list<string> $ids
     *
     * @return list<Item> the readable ones, in the order of $ids
     */
    private function readableItems(array $ids, PermissionMap $map): array
    {
        if ([] === $ids) {
            return [];
        }
        $found = [];
        foreach ($this->entityManager->getRepository(Item::class)->findBy(['id' => $ids]) as $item) {
            if ($map->item($item->id(), $item->folder()->id())->atLeast(Permission::Read)) {
                $found[$item->id()] = $item;
            }
        }
        $ordered = [];
        foreach ($ids as $id) {
            if (isset($found[$id])) {
                $ordered[] = $found[$id];
            }
        }

        return $ordered;
    }

    /**
     * One snapshot for several calls on the same page.
     */
    public function permissionsFor(TenantUser $user): PermissionMap
    {
        return $this->permissions->for($user);
    }

    public function isVisible(Folder $folder, TenantUser $user, ?PermissionMap $map = null): bool
    {
        return ($map ?? $this->permissions->for($user))->isVisible($folder->id());
    }

    /**
     * @return list<Folder>
     */
    public function subfolders(Folder $folder, TenantUser $user, ?PermissionMap $map = null): array
    {
        $map ??= $this->permissions->for($user);

        return array_values(array_filter($this->vault->subfolders($folder), static fn (Folder $child): bool => $map->isVisible($child->id())));
    }

    /**
     * Items of the folder the user may read, with what the user may do.
     *
     * @return list<array{item: Item, permission: Permission}>
     */
    public function items(Folder $folder, TenantUser $user, ?PermissionMap $map = null): array
    {
        $map ??= $this->permissions->for($user);
        $visible = [];
        foreach ($this->vault->itemsIn($folder) as $item) {
            $permission = $map->item($item->id(), $folder->id());
            if ($permission->atLeast(Permission::Read)) {
                $visible[] = ['item' => $item, 'permission' => $permission];
            }
        }

        return $visible;
    }

    public function folderPermission(Folder $folder, TenantUser $user, ?PermissionMap $map = null): Permission
    {
        return null === $map ? $this->access->permission($user, $this->paths->forFolder($folder)) : $map->folder($folder->id());
    }

    /**
     * The folders above, top first (all visible: they lead to this one).
     *
     * @return list<Folder>
     */
    public function ancestors(Folder $folder): array
    {
        $chain = [];
        for ($current = $this->vault->parentOf($folder); null !== $current && \count($chain) <= Vault::MAX_DEPTH; $current = $this->vault->parentOf($current)) {
            array_unshift($chain, $current);
        }

        return $chain;
    }

    public function findFolder(string $id): ?Folder
    {
        return $this->entityManager->find(Folder::class, $id);
    }

    public function findItem(string $id): ?Item
    {
        return $this->entityManager->find(Item::class, $id);
    }
}
