<?php

declare(strict_types=1);

namespace Keystead\Vault\Acl;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Access\AclEntry;
use Keystead\Access\AclPath;
use Keystead\Access\Permission;
use Keystead\Identity\Principal\PrincipalType;
use Keystead\Vault\Domain\Folder;
use Keystead\Vault\Domain\FolderAclEntry;
use Keystead\Vault\Domain\Item;
use Keystead\Vault\Domain\ItemAclEntry;

/**
 * Describes folders and items to the access-control layer: their tenant,
 * personal owner and ACL entries, nearest level first.
 */
final readonly class AclPaths
{
    private const int MAX_DEPTH = 256;

    public function __construct(private EntityManagerInterface $entityManager)
    {
    }

    public function forItem(Item $item): AclPath
    {
        $folderPath = $this->forFolder($item->folder());
        $own = array_map(static fn (ItemAclEntry $e): AclEntry => $e->toAclEntry(), $this->itemEntries($item));

        return new AclPath($folderPath->tenantId, $folderPath->personalOwnerId, [$own, ...$folderPath->levels]);
    }

    public function forFolder(Folder $folder): AclPath
    {
        $levels = [];
        $owner = null;
        for ($current = $folder, $depth = 0; null !== $current; $current = $this->parentOf($current), ++$depth) {
            if ($depth > self::MAX_DEPTH) {
                throw new \RuntimeException(\sprintf('Folder %s is nested too deeply or in a cycle.', $folder->id()));
            }
            $owner ??= $current->owner()?->id();
            $levels[] = array_map(static fn (FolderAclEntry $e): AclEntry => $e->toAclEntry(), $this->folderEntries($current));
        }

        return new AclPath($folder->tenantId(), $owner, $levels);
    }

    /**
     * The path as the database holds it now, bypassing entities already
     * loaded in this request (Doctrine keeps their state, so an access level
     * changed by another request would otherwise go unnoticed). For the
     * check under an item lock; the item must have been refreshed.
     */
    public function forItemAsStored(Item $item): AclPath
    {
        $connection = $this->entityManager->getConnection();
        $tenant = $item->tenantId()->value;
        $levels = [$this->storedEntries('item_acl', 'item_id', $item->id(), $tenant)];
        $owner = null;
        $folderId = $item->folder()->id();
        for ($depth = 0; null !== $folderId; ++$depth) {
            if ($depth > self::MAX_DEPTH) {
                throw new \RuntimeException(\sprintf('Folder %s is nested too deeply or in a cycle.', $item->folder()->id()));
            }
            $row = $connection->fetchAssociative('SELECT parent_id, owner_id FROM folders WHERE id = ? AND tenant_id = ?', [$folderId, $tenant]);
            if (false === $row) {
                throw new \RuntimeException(\sprintf('Folder %s is missing.', $folderId));
            }
            $ownerId = $row['owner_id'] ?? null;
            $owner ??= \is_string($ownerId) ? $ownerId : null;
            $levels[] = $this->storedEntries('folder_acl', 'folder_id', $folderId, $tenant);
            $parentId = $row['parent_id'] ?? null;
            $folderId = \is_string($parentId) ? $parentId : null;
        }

        return new AclPath($item->tenantId(), $owner, $levels);
    }

    /**
     * @return list<FolderAclEntry>
     */
    public function folderEntries(Folder $folder): array
    {
        return $this->entityManager->getRepository(FolderAclEntry::class)->findBy(['folder' => $folder]);
    }

    /**
     * @return list<ItemAclEntry>
     */
    public function itemEntries(Item $item): array
    {
        return $this->entityManager->getRepository(ItemAclEntry::class)->findBy(['item' => $item]);
    }

    /**
     * @param 'folder_acl'|'item_acl' $table
     * @param 'folder_id'|'item_id'   $column
     *
     * @return list<AclEntry>
     */
    private function storedEntries(string $table, string $column, string $id, string $tenant): array
    {
        $rows = $this->entityManager->getConnection()->fetchAllAssociative(
            \sprintf('SELECT principal_type, principal_id, level FROM %s WHERE %s = ? AND tenant_id = ?', $table, $column),
            [$id, $tenant],
        );

        $entries = [];
        foreach ($rows as $row) {
            $type = $row['principal_type'] ?? null;
            $principal = $row['principal_id'] ?? null;
            $level = $row['level'] ?? null;
            if (!\is_string($type) || !\is_string($principal) || !\is_string($level)) {
                throw new \RuntimeException('Access rule row is incomplete.');
            }
            $entries[] = new AclEntry(PrincipalType::from($type), $principal, Permission::from($level));
        }

        return $entries;
    }

    private function parentOf(Folder $folder): ?Folder
    {
        $id = $folder->parentId();

        return null === $id ? null : $this->entityManager->find(Folder::class, $id);
    }
}
