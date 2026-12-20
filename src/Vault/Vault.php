<?php

declare(strict_types=1);

namespace Keystead\Vault;

use Doctrine\DBAL\LockMode;
use Doctrine\ORM\EntityManagerInterface;
use Keystead\Access\AccessControlService;
use Keystead\Access\AclPath;
use Keystead\Access\Permission;
use Keystead\Audit\Actor;
use Keystead\Audit\ActorType;
use Keystead\Audit\AuditTrail;
use Keystead\Crypto\DecryptionFailed;
use Keystead\Crypto\SymmetricKey;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Group\Group;
use Keystead\Identity\Group\Groups;
use Keystead\Identity\Principal\PrincipalKeys;
use Keystead\Identity\Principal\PrincipalType;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\TenantRepository;
use Keystead\Vault\Acl\AclPaths;
use Keystead\Vault\Crypto\ItemCrypto;
use Keystead\Vault\Crypto\ItemShares;
use Keystead\Vault\Domain\Folder;
use Keystead\Vault\Domain\FolderAclEntry;
use Keystead\Vault\Domain\Item;
use Keystead\Vault\Domain\ItemAclEntry;
use Keystead\Vault\Domain\ItemField;
use Keystead\Vault\Domain\ItemKeyShare;
use Keystead\Vault\Domain\ItemMetadata;
use Keystead\Vault\Domain\ItemType;
use Keystead\Vault\Domain\ItemVersion;
use Keystead\Vault\Domain\SecretFields;
use Psr\Clock\ClockInterface;

/**
 * Folders and items of the current tenant, their ACLs and their secrets.
 *
 * Every operation asks AccessControlService first (ADR 0019):
 * - read: reveal secrets, read the history;
 * - write: change metadata and secrets, create items in a folder;
 * - manage: change ACLs, delete items, create, move and delete subfolders.
 * Top-level shared folders are created by tenant administrators and
 * managers, who then manage them. Personal folders belong to their owner
 * and take no ACLs.
 *
 * Key shares follow the ACLs (ItemShares); decrypting additionally needs a
 * share the user can open, so the cryptography limits who could ever read.
 * Every change, every reveal and every refusal is audited in the tenant's
 * chain; secret values and titles never are.
 *
 * Domain errors are decided inside transactions but thrown after them:
 * an exception inside wrapInTransaction() closes the entity manager.
 */
final readonly class Vault
{
    public const string PERSONAL_ROOT_NAME = 'Personal';

    public function __construct(
        private EntityManagerInterface $entityManager,
        private TenantContext $context,
        private TenantRepository $tenants,
        private PrincipalKeys $principalKeys,
        private Groups $groups,
        private AccessControlService $access,
        private AclPaths $paths,
        private ItemShares $shares,
        private AuditTrail $trail,
        private ClockInterface $clock,
    ) {
    }

    /**
     * The root of the user's personal folder tree (created on first use).
     */
    public function personalRoot(TenantUser $user): Folder
    {
        $this->assertSameTenant($user);
        $existing = $this->findPersonalRoot($user);
        if (null !== $existing) {
            return $existing;
        }

        return $this->entityManager->wrapInTransaction(function () use ($user): Folder {
            $this->lockFolderTree();
            $existing = $this->findPersonalRoot($user);
            if (null !== $existing) {
                return $existing;
            }
            $folder = new Folder($this->context->current(), self::PERSONAL_ROOT_NAME, null, $user, $this->clock->now());
            $this->entityManager->persist($folder);
            $this->entityManager->flush();
            $this->trail->recordTenantEvent('folder.created', $this->actor($user), ['personal' => true], 'folder', $folder->id());

            return $folder;
        });
    }

    /**
     * Creates a folder below $parent, or a top-level shared folder (which
     * its creator then manages).
     *
     * @throws NoAccess
     * @throws \InvalidArgumentException for an invalid name or a parent that no longer exists
     */
    public function createFolder(string $name, ?Folder $parent, TenantUser $author): Folder
    {
        $this->assertSameTenant($author);
        $this->assertSameTenant($parent);
        if (null === $parent ? !$this->access->mayCreateTopLevelFolder($author) : !$this->allows($author, $this->paths->forFolder($parent), Permission::Manage)) {
            $this->deniedFolder($parent, $author, 'create_folder');
        }
        $folder = $this->entityManager->wrapInTransaction(function () use ($name, $parent, $author): ?Folder {
            $this->lockFolderTree();
            if (null !== $parent && null === $this->entityManager->find(Folder::class, $parent->id())) {
                return null;
            }
            $folder = new Folder($this->context->current(), $name, $parent, null, $this->clock->now());
            $this->entityManager->persist($folder);
            if (null === $parent) {
                $this->entityManager->persist(new FolderAclEntry($folder, PrincipalType::User, $author->id(), Permission::Manage, $this->clock->now()));
            }
            $this->entityManager->flush();
            $this->trail->recordTenantEvent('folder.created', $this->actor($author), ['parent' => $parent?->id()], 'folder', $folder->id());

            return $folder;
        });

        return $folder ?? throw new \InvalidArgumentException('The parent folder no longer exists.');
    }

    /**
     * Deletes an empty folder (no items, no subfolders).
     *
     * @throws NoAccess
     * @throws \InvalidArgumentException when the folder is a personal root or not empty
     */
    public function deleteFolder(Folder $folder, TenantUser $actor): void
    {
        $this->assertSameTenant($folder);
        if ($folder->isPersonalRoot()) {
            throw new \InvalidArgumentException('A personal root folder cannot be deleted.');
        }
        if (!$this->allows($actor, $this->paths->forFolder($folder), Permission::Manage)) {
            $this->deniedFolder($folder, $actor, 'delete_folder');
        }
        $deleted = $this->entityManager->wrapInTransaction(function () use ($folder, $actor): bool {
            $this->lockFolderTree();
            if ([] !== $this->itemsIn($folder) || [] !== $this->subfolders($folder, 1)) {
                return false;
            }
            $id = $folder->id();
            foreach ($this->paths->folderEntries($folder) as $entry) {
                $this->entityManager->remove($entry);
            }
            $this->entityManager->remove($folder);
            $this->entityManager->flush();
            $this->trail->recordTenantEvent('folder.deleted', $this->actor($actor), [], 'folder', $id);

            return true;
        });
        if (!$deleted) {
            throw new \InvalidArgumentException('Only empty folders can be deleted.');
        }
    }

    /**
     * Moves a folder below another one (or to the top), within the same
     * personal or shared area and never into its own subtree. The items
     * below inherit other ACLs afterwards, so their key shares are renewed.
     *
     * @throws NoAccess
     * @throws \InvalidArgumentException
     */
    public function moveFolder(Folder $folder, ?Folder $parent, TenantUser $actor): void
    {
        $this->assertSameTenant($folder);
        $this->assertSameTenant($parent);
        if ($folder->isPersonalRoot()) {
            throw new \InvalidArgumentException('A personal root folder cannot be moved.');
        }
        if ($parent?->owner() !== $folder->owner() || (null === $parent && null !== $folder->owner())) {
            throw new \InvalidArgumentException('Folders move only within the same personal or shared area.');
        }
        $mayLeave = $this->allows($actor, $this->paths->forFolder($folder), Permission::Manage);
        $mayEnter = null === $parent ? $this->access->mayCreateTopLevelFolder($actor) : $this->allows($actor, $this->paths->forFolder($parent), Permission::Manage);
        if (!$mayLeave || !$mayEnter) {
            $this->deniedFolder($folder, $actor, 'move_folder');
        }
        // The cycle check runs under the tenant's folder-tree lock, so two
        // concurrent moves cannot both pass it.
        $moved = $this->entityManager->wrapInTransaction(function () use ($folder, $parent, $actor): bool {
            $this->lockFolderTree();
            for ($ancestor = $parent, $depth = 0; null !== $ancestor; $ancestor = $this->parentOf($ancestor), ++$depth) {
                if ($ancestor->id() === $folder->id() || $depth > 256) {
                    return false;
                }
            }
            $folder->setParent($parent);
            $this->entityManager->flush();
            $this->resealItemsBelow($folder);
            $this->trail->recordTenantEvent('folder.moved', $this->actor($actor), ['parent' => $parent?->id()], 'folder', $folder->id());

            return true;
        });
        if (!$moved) {
            throw new \InvalidArgumentException('A folder cannot be moved into itself.');
        }
    }

    public function parentOf(Folder $folder): ?Folder
    {
        $id = $folder->parentId();

        return null === $id ? null : $this->entityManager->find(Folder::class, $id);
    }

    /**
     * @return list<Folder>
     */
    public function subfolders(?Folder $folder, ?int $limit = null): array
    {
        return $this->entityManager->getRepository(Folder::class)->findBy(['parentId' => $folder?->id()], ['name' => 'ASC'], $limit);
    }

    /**
     * Creates an item with its first version. The data key is sealed to
     * every principal the folder's ACLs allow to read (ItemShares).
     *
     * @throws NoAccess
     */
    public function createItem(Folder $folder, ItemType $type, ItemMetadata $metadata, SecretFields $secrets, TenantUser $author): Item
    {
        $this->assertSameTenant($folder);
        if (!$this->allows($author, $this->paths->forFolder($folder), Permission::Write)) {
            $this->deniedFolder($folder, $author, 'create_item');
        }

        return $this->entityManager->wrapInTransaction(function () use ($folder, $type, $metadata, $secrets, $author): Item {
            $now = $this->clock->now();
            $item = new Item($this->context->current(), $folder, $type, $metadata, $now);
            $this->entityManager->persist($item);
            $dataKey = SymmetricKey::generate();
            $this->writeVersion($item, $dataKey, $secrets, $author);
            $this->shares->sealNew($item, $dataKey);
            $this->entityManager->flush();
            $this->trail->recordTenantEvent('item.created', $this->actor($author), ['type' => $type->value, 'folder' => $folder->id()], 'item', $item->id());

            return $item;
        });
    }

    /**
     * Saves new secrets as a new version (earlier versions stay readable).
     * Clears a rotation recommendation: the secret has been changed.
     *
     * @throws NoAccess
     */
    public function saveSecrets(Item $item, SecretFields $secrets, TenantUser $author): ItemVersion
    {
        $this->requirePermission($item, $author, Permission::Write, 'save');
        $version = $this->entityManager->wrapInTransaction(function () use ($item, $secrets, $author): ?ItemVersion {
            $this->entityManager->refresh($item, LockMode::PESSIMISTIC_WRITE);
            $dataKey = $this->tryDataKey($item, $item->dataKeyVersion(), $author);
            if (null === $dataKey) {
                return null;
            }
            $version = $this->writeVersion($item, $dataKey, $secrets, $author);
            $item->recommendRotation(false);
            $this->entityManager->flush();
            $this->trail->recordTenantEvent('item.secrets_saved', $this->actor($author), ['version' => $version->version(), 'fields' => implode(',', $secrets->names())], 'item', $item->id());

            return $version;
        });

        return $version ?? $this->denied($item, $author, 'save');
    }

    /**
     * @throws NoAccess
     */
    public function describe(Item $item, ItemMetadata $metadata, TenantUser $author): void
    {
        $this->requirePermission($item, $author, Permission::Write, 'describe');
        $this->entityManager->wrapInTransaction(function () use ($item, $metadata, $author): void {
            $item->describe($metadata, $this->clock->now());
            $this->entityManager->flush();
            $this->trail->recordTenantEvent('item.updated', $this->actor($author), [], 'item', $item->id());
        });
    }

    /**
     * Decrypts the secrets of a version (default: the current one) for the
     * user. Audited, with the field names only; refusals are audited too.
     *
     * @throws NoAccess
     */
    public function reveal(Item $item, TenantUser $user, ?int $version = null): SecretFields
    {
        $this->requirePermission($item, $user, Permission::Read, 'reveal');
        $itemVersion = $this->version($item, $version ?? $item->currentVersion());
        $dataKey = $this->tryDataKey($item, $itemVersion->dataKeyVersion(), $user) ?? $this->denied($item, $user, 'reveal');

        $values = [];
        foreach ($this->entityManager->getRepository(ItemField::class)->findBy(['version' => $itemVersion]) as $field) {
            try {
                $values[$field->name()] = ItemCrypto::decryptField($dataKey, $item, $itemVersion->version(), $itemVersion->dataKeyVersion(), $field->name(), $field->ciphertext());
            } catch (DecryptionFailed $e) {
                throw new \RuntimeException(\sprintf('A secret of item %s is damaged.', $item->id()), 0, $e);
            }
        }
        $secrets = new SecretFields($values);
        $this->trail->recordTenantEvent('item.secrets_revealed', $this->actor($user), ['version' => $itemVersion->version(), 'fields' => implode(',', $secrets->names())], 'item', $item->id());

        return $secrets;
    }

    /**
     * What the user may do with the item.
     */
    public function permission(Item $item, TenantUser $user): Permission
    {
        return $this->access->permission($user, $this->paths->forItem($item));
    }

    /**
     * Sets (or with null removes) the ACL entry of a user or group on a
     * shared folder or an item. Permission::None denies. The acting user
     * needs manage there and cannot grant more than they have; the last
     * manage entry of a top-level folder stays. Key shares of the affected
     * items are renewed; whoever lost access no longer holds the current
     * data key.
     *
     * @throws NoAccess
     * @throws \InvalidArgumentException for a personal folder, another tenant, or removing the last manager
     */
    public function setAccess(Folder|Item $target, TenantUser|Group $principal, ?Permission $level, TenantUser $actor): void
    {
        $this->assertSameTenant($principal);
        $this->assertSameTenant($target);
        $path = $target instanceof Item ? $this->paths->forItem($target) : $this->paths->forFolder($target);
        if (null !== $path->personalOwnerId) {
            throw new \InvalidArgumentException('Personal folders and their items take no access rules.');
        }
        $own = $this->access->permission($actor, $path);
        if (!$own->atLeast(Permission::Manage) || (null !== $level && !$own->atLeast($level))) {
            $target instanceof Item ? $this->denied($target, $actor, 'set_access') : $this->deniedFolder($target, $actor, 'set_access');
        }
        [$type, $id] = self::principal($principal);

        $outcome = $this->entityManager->wrapInTransaction(function () use ($target, $type, $id, $level, $actor): string {
            $this->lockFolderTree();
            $entries = $target instanceof Item ? $this->paths->itemEntries($target) : $this->paths->folderEntries($target);
            $existing = null;
            $managersLeft = 0;
            foreach ($entries as $entry) {
                if ($entry->principalType() === $type && $entry->principalId() === $id) {
                    $existing = $entry;
                } elseif (Permission::Manage === $entry->level()) {
                    ++$managersLeft;
                }
            }
            if ($target instanceof Folder && null === $target->parentId() && 0 === $managersLeft && Permission::Manage !== $level) {
                return 'last_manager';
            }
            $from = $existing?->level();
            if ($from === $level) {
                return 'unchanged';
            }
            if (null === $level) {
                $this->entityManager->remove($existing); // not null: removing nothing returned "unchanged" above
            } elseif (null !== $existing) {
                $existing->change($level, $this->clock->now());
            } else {
                $this->entityManager->persist($target instanceof Item
                    ? new ItemAclEntry($target, $type, $id, $level, $this->clock->now())
                    : new FolderAclEntry($target, $type, $id, $level, $this->clock->now()));
            }
            $this->entityManager->flush();
            if ($target instanceof Item) {
                $this->resealItem($target);
            } else {
                $this->resealItemsBelow($target);
            }
            $kind = $target instanceof Item ? 'item' : 'folder';
            $this->trail->recordTenantEvent($kind.'.access_changed', $this->actor($actor), ['principal_type' => $type->value, 'principal' => $id, 'from' => $from?->value, 'to' => $level?->value], $kind, $target->id());

            return 'changed';
        });
        if ('last_manager' === $outcome) {
            throw new \InvalidArgumentException('A top-level folder keeps at least one entry with manage.');
        }
    }

    /**
     * @return list<FolderAclEntry|ItemAclEntry>
     *
     * @throws NoAccess
     */
    public function accessRules(Folder|Item $target, TenantUser $user): array
    {
        $this->assertSameTenant($target);
        if ($target instanceof Item) {
            $this->requirePermission($target, $user, Permission::Manage, 'read_access');

            return $this->paths->itemEntries($target);
        }
        if (!$this->allows($user, $this->paths->forFolder($target), Permission::Manage)) {
            $this->deniedFolder($target, $user, 'read_access');
        }

        return $this->paths->folderEntries($target);
    }

    /**
     * @return list<ItemVersion> newest first
     *
     * @throws NoAccess
     */
    public function history(Item $item, TenantUser $user): array
    {
        $this->requirePermission($item, $user, Permission::Read, 'history');

        return $this->entityManager->getRepository(ItemVersion::class)->findBy(['item' => $item], ['version' => 'DESC']);
    }

    /**
     * @throws NoAccess
     */
    public function delete(Item $item, TenantUser $actor): void
    {
        $this->requirePermission($item, $actor, Permission::Manage, 'delete');
        $this->entityManager->wrapInTransaction(function () use ($item, $actor): void {
            $id = $item->id();
            foreach ($this->entityManager->getRepository(ItemVersion::class)->findBy(['item' => $item]) as $version) {
                foreach ($this->entityManager->getRepository(ItemField::class)->findBy(['version' => $version]) as $field) {
                    $this->entityManager->remove($field);
                }
                $this->entityManager->remove($version);
            }
            foreach ($this->entityManager->getRepository(ItemKeyShare::class)->findBy(['item' => $item]) as $share) {
                $this->entityManager->remove($share);
            }
            foreach ($this->paths->itemEntries($item) as $entry) {
                $this->entityManager->remove($entry);
            }
            $this->entityManager->remove($item);
            $this->entityManager->flush();
            $this->trail->recordTenantEvent('item.deleted', $this->actor($actor), [], 'item', $id);
        });
    }

    /**
     * @return list<Item>
     */
    public function itemsIn(Folder $folder): array
    {
        return $this->entityManager->getRepository(Item::class)->findBy(['folder' => $folder], ['title' => 'ASC']);
    }

    /**
     * Renews the key shares of every item of the tenant, for example after
     * the administrator visibility changed. Runs in its own transactions,
     * one per item, and can be repeated.
     *
     * @return int items whose shares changed
     */
    public function resealAll(): int
    {
        $changed = 0;
        foreach ($this->entityManager->getRepository(Item::class)->findBy([], ['id' => 'ASC']) as $item) {
            $changed += $this->entityManager->wrapInTransaction(fn (): bool => $this->resealItem($item)) ? 1 : 0;
        }

        return $changed;
    }

    private function resealItemsBelow(Folder $folder): void
    {
        $pending = [$folder];
        for ($seen = 0; [] !== $pending; ++$seen) {
            if ($seen > 100000) {
                throw new \RuntimeException('Folder tree too large or cyclic.');
            }
            $current = array_shift($pending);
            foreach ($this->itemsIn($current) as $item) {
                $this->resealItem($item);
            }
            array_push($pending, ...$this->subfolders($current));
        }
    }

    private function resealItem(Item $item): bool
    {
        $this->entityManager->refresh($item, LockMode::PESSIMISTIC_WRITE);
        $changed = $this->shares->reseal($item);
        $this->entityManager->flush();

        return $changed;
    }

    private function writeVersion(Item $item, SymmetricKey $dataKey, SecretFields $secrets, TenantUser $author): ItemVersion
    {
        $number = $item->nextVersion($this->clock->now());
        $version = new ItemVersion($item, $number, $item->dataKeyVersion(), $author->id(), $this->clock->now());
        $this->entityManager->persist($version);
        foreach ($secrets->all() as $name => $value) {
            $this->entityManager->persist(new ItemField($version, $name, ItemCrypto::encryptField($dataKey, $item, $number, $item->dataKeyVersion(), $name, $value)));
        }

        return $version;
    }

    private function allows(TenantUser $user, AclPath $path, Permission $needed): bool
    {
        return $this->access->allows($user, $path, $needed);
    }

    /**
     * @throws NoAccess
     */
    private function requirePermission(Item $item, TenantUser $user, Permission $needed, string $operation): void
    {
        $this->assertSameTenant($item);
        if (!$this->allows($user, $this->paths->forItem($item), $needed)) {
            $this->denied($item, $user, $operation);
        }
    }

    /**
     * Opens the data key with the user's own share or the share of a group
     * the user belongs to now; null when there is none.
     */
    private function tryDataKey(Item $item, int $dataKeyVersion, TenantUser $user): ?SymmetricKey
    {
        if (!$user->tenantId()->equals($this->context->current()) || !$item->tenantId()->equals($this->context->current())) {
            return null;
        }
        $own = $this->shareFor($item, $dataKeyVersion, PrincipalType::User, $user->id());
        if (null !== $own) {
            return ItemCrypto::open($this->principalKeys->keyPairOf($user), $own->sealedKey(), $item, $dataKeyVersion, PrincipalType::User, $user->id());
        }
        foreach ($this->groups->groupsOf($user) as $group) {
            $share = $this->shareFor($item, $dataKeyVersion, PrincipalType::Group, $group->id());
            if (null !== $share) {
                return ItemCrypto::open($this->principalKeys->keyPairOf($group), $share->sealedKey(), $item, $dataKeyVersion, PrincipalType::Group, $group->id());
            }
        }

        return null;
    }

    /**
     * Audits the refusal and throws.
     *
     * @throws NoAccess
     */
    private function denied(Item $item, TenantUser $user, string $operation): never
    {
        $this->trail->recordTenantEvent('item.access_denied', $this->actor($user), ['operation' => $operation], 'item', $item->id());

        throw new NoAccess();
    }

    /**
     * @throws NoAccess
     */
    private function deniedFolder(?Folder $folder, TenantUser $user, string $operation): never
    {
        $this->trail->recordTenantEvent('folder.access_denied', $this->actor($user), ['operation' => $operation], 'folder', $folder?->id());

        throw new NoAccess();
    }

    private function shareFor(Item $item, int $dataKeyVersion, PrincipalType $type, string $id): ?ItemKeyShare
    {
        return $this->entityManager->getRepository(ItemKeyShare::class)->findOneBy(['item' => $item, 'dataKeyVersion' => $dataKeyVersion, 'principalType' => $type, 'principalId' => $id]);
    }

    private function version(Item $item, int $version): ItemVersion
    {
        return $this->entityManager->getRepository(ItemVersion::class)->findOneBy(['item' => $item, 'version' => $version])
            ?? throw new \InvalidArgumentException('No such version.');
    }

    private function findPersonalRoot(TenantUser $user): ?Folder
    {
        return $this->entityManager->getRepository(Folder::class)->findOneBy(['owner' => $user, 'parentId' => null], ['createdAt' => 'ASC']);
    }

    /**
     * Serialises changes to the tenant's folder tree and ACLs (row lock on
     * the tenant).
     */
    private function lockFolderTree(): void
    {
        $this->entityManager->getConnection()->createQueryBuilder()
            ->select('id')->from('tenants')->where('id = :id')
            ->setParameter('id', $this->context->current()->value)
            ->forUpdate()
            ->fetchOne();
    }

    /**
     * @throws \InvalidArgumentException for an object of another tenant
     */
    private function assertSameTenant(TenantUser|Group|Folder|Item|null $object): void
    {
        if (null !== $object && !$object->tenantId()->equals($this->context->current())) {
            throw new \InvalidArgumentException('Object of another tenant.');
        }
    }

    /**
     * @return array{PrincipalType, string}
     */
    private static function principal(TenantUser|Group $principal): array
    {
        return $principal instanceof Group ? [PrincipalType::Group, $principal->id()] : [PrincipalType::User, $principal->id()];
    }

    private function actor(TenantUser $user): Actor
    {
        $prefix = $this->tenants->find($this->context->current())?->prefix()->value ?? '?';

        return Actor::of(ActorType::User, $user->id(), $prefix.'\\'.$user->username());
    }
}
