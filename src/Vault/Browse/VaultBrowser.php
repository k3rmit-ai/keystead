<?php

declare(strict_types=1);

namespace Keystead\Vault\Browse;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Access\AccessControlService;
use Keystead\Access\Permission;
use Keystead\Identity\Account\TenantUser;
use Keystead\Vault\Acl\AclPaths;
use Keystead\Vault\Domain\Folder;
use Keystead\Vault\Domain\Item;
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
 * Every call walks the tree anew; there is no cache that could outlive an
 * ACL change. Search (milestone 0.3, part 5) adds a set-based filter for
 * large vaults.
 */
final readonly class VaultBrowser
{
    /**
     * Folders one walk may look at below folders the user cannot read
     * itself. Beyond that, what lies deeper counts as not visible: a page
     * view must not cost an unbounded number of queries.
     */
    public const int WALK_BUDGET = 2000;

    public function __construct(
        private EntityManagerInterface $entityManager,
        private Vault $vault,
        private AccessControlService $access,
        private AclPaths $paths,
    ) {
    }

    /**
     * The user's personal root, the visible top-level shared folders and,
     * for administrators with visibility, the personal roots of others.
     */
    public function roots(TenantUser $user): Roots
    {
        $personal = $this->vault->personalRoot($user);
        $shared = [];
        $others = [];
        $memo = [];
        $budget = self::WALK_BUDGET;
        foreach ($this->vault->subfolders(null) as $folder) {
            if ($folder->id() === $personal->id() || !$this->visible($folder, $user, $memo, 0, $budget)) {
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

    public function isVisible(Folder $folder, TenantUser $user): bool
    {
        $memo = [];
        $budget = self::WALK_BUDGET;

        return $this->visible($folder, $user, $memo, 0, $budget);
    }

    /**
     * @return list<Folder>
     */
    public function subfolders(Folder $folder, TenantUser $user): array
    {
        $memo = [];
        $budget = self::WALK_BUDGET;

        return array_values(array_filter(
            $this->vault->subfolders($folder),
            function (Folder $child) use ($user, &$memo, &$budget): bool {
                return $this->visible($child, $user, $memo, 0, $budget);
            },
        ));
    }

    /**
     * Items of the folder the user may read, with what the user may do.
     *
     * @return list<array{item: Item, permission: Permission}>
     */
    public function items(Folder $folder, TenantUser $user): array
    {
        $visible = [];
        foreach ($this->vault->itemsIn($folder) as $item) {
            $permission = $this->vault->permission($item, $user);
            if ($permission->atLeast(Permission::Read)) {
                $visible[] = ['item' => $item, 'permission' => $permission];
            }
        }

        return $visible;
    }

    public function folderPermission(Folder $folder, TenantUser $user): Permission
    {
        return $this->access->permission($user, $this->paths->forFolder($folder));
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

    /**
     * @param array<string, bool> $memo   folder id => visible, for one walk
     * @param int                 $budget folders this walk may still look at
     */
    private function visible(Folder $folder, TenantUser $user, array &$memo, int $depth, int &$budget): bool
    {
        if (isset($memo[$folder->id()])) {
            return $memo[$folder->id()];
        }
        if (--$budget < 0) {
            return false;
        }
        $visible = $this->folderPermission($folder, $user)->atLeast(Permission::Read);
        // Personal trees take no ACLs: what is not readable at the top is
        // not readable further down either, so there is no need to descend.
        if (!$visible && null === $folder->owner() && $depth <= Vault::MAX_DEPTH) {
            $visible = [] !== $this->items($folder, $user);
            foreach ($visible ? [] : $this->vault->subfolders($folder) as $child) {
                if ($this->visible($child, $user, $memo, $depth + 1, $budget)) {
                    $visible = true;
                    break;
                }
            }
        }

        return $memo[$folder->id()] = $visible;
    }
}
