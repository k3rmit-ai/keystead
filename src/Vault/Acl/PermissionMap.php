<?php

declare(strict_types=1);

namespace Keystead\Vault\Acl;

use Keystead\Access\Permission;

/**
 * One user's permissions on the whole folder tree of the tenant, from
 * EffectivePermissions. A snapshot: compute a new one after a change.
 */
final readonly class PermissionMap
{
    /** @var array<string, true> */
    private array $visible;

    /**
     * @param array<string, ?string>    $parents     folder id => parent id
     * @param array<string, Permission> $folders     folder id => permission
     * @param array<string, Permission> $items       item id => permission, only items with own entries for the user
     * @param array<string, string>     $itemFolders item id => folder id, for the same items
     */
    public function __construct(
        private array $parents,
        private array $folders,
        private array $items,
        array $itemFolders,
    ) {
        // Visible: readable folders, folders holding an item readable
        // through its own entry, and every folder above those.
        $visible = [];
        $starts = array_keys(array_filter($folders, static fn (Permission $p): bool => $p->atLeast(Permission::Read)));
        foreach ($items as $itemId => $permission) {
            if ($permission->atLeast(Permission::Read) && isset($itemFolders[$itemId])) {
                $starts[] = $itemFolders[$itemId];
            }
        }
        foreach ($starts as $id) {
            for ($current = $id, $depth = 0; null !== $current && !isset($visible[$current]) && $depth <= 256; $current = $parents[$current] ?? null, ++$depth) {
                $visible[$current] = true;
            }
        }
        $this->visible = $visible;
    }

    public function folder(string $folderId): Permission
    {
        return $this->folders[$folderId] ?? Permission::None;
    }

    public function item(string $itemId, string $folderId): Permission
    {
        return $this->items[$itemId] ?? $this->folder($folderId);
    }

    /**
     * Readable, or leading to something readable.
     */
    public function isVisible(string $folderId): bool
    {
        return isset($this->visible[$folderId]);
    }

    /**
     * @return list<string>
     */
    public function readableFolderIds(): array
    {
        return array_map('strval', array_keys(array_filter($this->folders, static fn (Permission $p): bool => $p->atLeast(Permission::Read))));
    }

    /**
     * Items whose own entries decide for the user (the folder does not).
     *
     * @return list<string>
     */
    public function itemsWithOwnEntries(): array
    {
        return array_map('strval', array_keys($this->items));
    }

    /**
     * @return list<string>
     */
    public function readableItemsWithOwnEntries(): array
    {
        return array_map('strval', array_keys(array_filter($this->items, static fn (Permission $p): bool => $p->atLeast(Permission::Read))));
    }

    public function parentOf(string $folderId): ?string
    {
        return $this->parents[$folderId] ?? null;
    }
}
