<?php

declare(strict_types=1);

namespace Keystead\Vault\Acl;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Access\AclEntry;
use Keystead\Access\AclPath;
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

    private function parentOf(Folder $folder): ?Folder
    {
        $id = $folder->parentId();

        return null === $id ? null : $this->entityManager->find(Folder::class, $id);
    }
}
