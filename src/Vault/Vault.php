<?php

declare(strict_types=1);

namespace Keystead\Vault;

use Doctrine\DBAL\LockMode;
use Doctrine\ORM\EntityManagerInterface;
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
use Keystead\Vault\Crypto\ItemCrypto;
use Keystead\Vault\Domain\Folder;
use Keystead\Vault\Domain\Item;
use Keystead\Vault\Domain\ItemField;
use Keystead\Vault\Domain\ItemKeyShare;
use Keystead\Vault\Domain\ItemMetadata;
use Keystead\Vault\Domain\ItemType;
use Keystead\Vault\Domain\ItemVersion;
use Keystead\Vault\Domain\SecretFields;
use Psr\Clock\ClockInterface;

/**
 * Folders and items of the current tenant, and their secrets.
 *
 * Rules this class enforces itself, whatever the caller:
 * - a user decrypts an item only with a key share sealed to the user or to
 *   a group the user belongs to right now;
 * - changing, sharing, unsharing or deleting an item needs that access too;
 * - only its owner works in a personal folder tree;
 * - principals and folders must belong to the current tenant;
 * - revoking access replaces the item's data key, so later versions are
 *   sealed only to the remaining principals.
 *
 * Which principals receive shares and who may use shared folders is decided
 * by the access-control layer (milestone 0.3, part 3), which calls this
 * service. Every change, every reveal and every refused access is audited
 * in the tenant's chain; secret values never are.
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
     * @throws \InvalidArgumentException for another user's personal tree or an invalid name
     */
    public function createFolder(string $name, ?Folder $parent, TenantUser $author): Folder
    {
        $this->assertMayUseFolder($parent, $author);
        $folder = $this->entityManager->wrapInTransaction(function () use ($name, $parent, $author): ?Folder {
            $this->lockFolderTree();
            if (null !== $parent && null === $this->entityManager->find(Folder::class, $parent->id())) {
                return null;
            }
            $folder = new Folder($this->context->current(), $name, $parent, null, $this->clock->now());
            $this->entityManager->persist($folder);
            $this->entityManager->flush();
            $this->trail->recordTenantEvent('folder.created', $this->actor($author), ['parent' => $parent?->id()], 'folder', $folder->id());

            return $folder;
        });

        return $folder ?? throw new \InvalidArgumentException('The parent folder no longer exists.');
    }

    /**
     * Deletes an empty folder (no items, no subfolders).
     *
     * @throws \InvalidArgumentException when the folder is a personal root, someone else's or not empty
     */
    public function deleteFolder(Folder $folder, TenantUser $actor): void
    {
        $this->assertMayUseFolder($folder, $actor);
        if ($folder->isPersonalRoot()) {
            throw new \InvalidArgumentException('A personal root folder cannot be deleted.');
        }
        $deleted = $this->entityManager->wrapInTransaction(function () use ($folder, $actor): bool {
            $this->lockFolderTree();
            if ([] !== $this->itemsIn($folder) || [] !== $this->subfolders($folder, 1)) {
                return false;
            }
            $id = $folder->id();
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
     * personal or shared area and never into its own subtree.
     *
     * @throws \InvalidArgumentException
     */
    public function moveFolder(Folder $folder, ?Folder $parent, TenantUser $actor): void
    {
        $this->assertMayUseFolder($folder, $actor);
        $this->assertMayUseFolder($parent, $actor);
        if ($folder->isPersonalRoot()) {
            throw new \InvalidArgumentException('A personal root folder cannot be moved.');
        }
        if ($parent?->owner() !== $folder->owner() || (null === $parent && null !== $folder->owner())) {
            throw new \InvalidArgumentException('Folders move only within the same personal or shared area.');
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
     * Creates an item with its first version. The data key is sealed to the
     * author and to every reader given.
     *
     * @param list<TenantUser|Group> $readers
     *
     * @throws \InvalidArgumentException for a folder or principal the author may not use
     */
    public function createItem(Folder $folder, ItemType $type, ItemMetadata $metadata, SecretFields $secrets, TenantUser $author, array $readers = []): Item
    {
        $this->assertMayUseFolder($folder, $author);
        foreach ($readers as $reader) {
            $this->assertSameTenant($reader);
        }

        return $this->entityManager->wrapInTransaction(function () use ($folder, $type, $metadata, $secrets, $author, $readers): Item {
            $now = $this->clock->now();
            $item = new Item($this->context->current(), $folder, $type, $metadata, $now);
            $this->entityManager->persist($item);
            $dataKey = SymmetricKey::generate();
            $this->writeVersion($item, $dataKey, $secrets, $author);
            foreach ($this->uniquePrincipals([$author, ...$readers]) as $principal) {
                $this->share($item, $dataKey, $principal);
            }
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
        $this->requireAccess($item, $author);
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
        $this->requireAccess($item, $author);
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
     * Seals the item's current data key to another user or group. The
     * granting user must be able to open it.
     *
     * @throws NoAccess
     * @throws \InvalidArgumentException for a principal of another tenant
     */
    public function grant(Item $item, TenantUser|Group $principal, TenantUser $grantor): void
    {
        $this->assertSameTenant($principal);
        $this->requireAccess($item, $grantor);
        $granted = $this->entityManager->wrapInTransaction(function () use ($item, $principal, $grantor): bool {
            $this->entityManager->refresh($item, LockMode::PESSIMISTIC_WRITE);
            $dataKey = $this->tryDataKey($item, $item->dataKeyVersion(), $grantor);
            if (null === $dataKey) {
                return false;
            }
            [$type, $id] = self::principal($principal);
            if (null === $this->shareFor($item, $item->dataKeyVersion(), $type, $id)) {
                $this->share($item, $dataKey, $principal);
                $this->entityManager->flush();
                $this->trail->recordTenantEvent('item.shared', $this->actor($grantor), ['principal_type' => $type->value, 'principal' => $id], 'item', $item->id());
            }

            return true;
        });
        if (!$granted) {
            $this->denied($item, $grantor, 'grant');
        }
    }

    /**
     * Removes the principal's key shares and replaces the item's data key:
     * later versions are sealed only to the remaining principals. Changing
     * the secret is recommended (the principal may have seen it). The acting
     * user needs access to the item.
     *
     * @throws NoAccess
     */
    public function revoke(Item $item, TenantUser|Group $principal, TenantUser $actor): void
    {
        $this->assertSameTenant($principal);
        $this->requireAccess($item, $actor);
        $revoked = $this->entityManager->wrapInTransaction(function () use ($item, $principal, $actor): bool {
            $this->entityManager->refresh($item, LockMode::PESSIMISTIC_WRITE);
            if (null === $this->tryDataKey($item, $item->dataKeyVersion(), $actor)) {
                return false;
            }
            [$type, $id] = self::principal($principal);
            $shares = $this->entityManager->getRepository(ItemKeyShare::class)->findBy(['item' => $item, 'principalType' => $type, 'principalId' => $id]);
            if ([] === $shares) {
                return true;
            }

            // Principals that keep access to the current data key.
            $remaining = [];
            foreach ($this->entityManager->getRepository(ItemKeyShare::class)->findBy(['item' => $item, 'dataKeyVersion' => $item->dataKeyVersion()]) as $share) {
                if ($share->principalType() !== $type || $share->principalId() !== $id) {
                    $keeper = $this->principalEntity($share->principalType(), $share->principalId());
                    if (null !== $keeper) {
                        $remaining[] = $keeper;
                    }
                }
            }
            foreach ($shares as $share) {
                $this->entityManager->remove($share);
            }

            // A new data key for everything saved from now on, sealed only to
            // them. Earlier versions stay under their old key, which the
            // remaining principals still hold.
            $item->nextDataKeyVersion();
            $newKey = SymmetricKey::generate();
            foreach ($remaining as $keeper) {
                $this->share($item, $newKey, $keeper);
            }
            $item->recommendRotation();
            $this->entityManager->flush();
            $this->trail->recordTenantEvent('item.unshared', $this->actor($actor), ['principal_type' => $type->value, 'principal' => $id, 'data_key_version' => $item->dataKeyVersion()], 'item', $item->id());

            return true;
        });
        if (!$revoked) {
            $this->denied($item, $actor, 'revoke');
        }
    }

    /**
     * @return list<ItemVersion> newest first
     *
     * @throws NoAccess
     */
    public function history(Item $item, TenantUser $user): array
    {
        $this->requireAccess($item, $user);

        return $this->entityManager->getRepository(ItemVersion::class)->findBy(['item' => $item], ['version' => 'DESC']);
    }

    /**
     * @throws NoAccess
     */
    public function delete(Item $item, TenantUser $actor): void
    {
        $this->requireAccess($item, $actor);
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

    private function share(Item $item, SymmetricKey $dataKey, TenantUser|Group $principal): void
    {
        [$type, $id] = self::principal($principal);
        $sealed = ItemCrypto::seal($dataKey, $this->principalKeys->publicKeyOf($principal), $item, $item->dataKeyVersion(), $type, $id);
        $this->entityManager->persist(new ItemKeyShare($item, $item->dataKeyVersion(), $type, $id, $sealed, $this->clock->now()));
    }

    /**
     * @throws NoAccess
     */
    private function requireAccess(Item $item, TenantUser $user): void
    {
        if (null === $this->tryDataKey($item, $item->dataKeyVersion(), $user)) {
            $this->denied($item, $user, 'access');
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

    private function shareFor(Item $item, int $dataKeyVersion, PrincipalType $type, string $id): ?ItemKeyShare
    {
        return $this->entityManager->getRepository(ItemKeyShare::class)->findOneBy(['item' => $item, 'dataKeyVersion' => $dataKeyVersion, 'principalType' => $type, 'principalId' => $id]);
    }

    private function principalEntity(PrincipalType $type, string $id): TenantUser|Group|null
    {
        return PrincipalType::Group === $type ? $this->entityManager->find(Group::class, $id) : $this->entityManager->find(TenantUser::class, $id);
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
     * Serialises changes to the tenant's folder tree (row lock on the tenant).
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
     * @throws \InvalidArgumentException for another user's personal tree or another tenant's folder
     */
    private function assertMayUseFolder(?Folder $folder, TenantUser $user): void
    {
        $this->assertSameTenant($user);
        if (null === $folder) {
            return;
        }
        if (!$folder->tenantId()->equals($this->context->current())) {
            throw new \InvalidArgumentException('Folder of another tenant.');
        }
        $owner = $folder->owner();
        if (null !== $owner && $owner->id() !== $user->id()) {
            throw new \InvalidArgumentException('Only its owner works in a personal folder.');
        }
    }

    /**
     * @throws \InvalidArgumentException
     */
    private function assertSameTenant(TenantUser|Group $principal): void
    {
        if (!$principal->tenantId()->equals($this->context->current())) {
            throw new \InvalidArgumentException('Principal of another tenant.');
        }
    }

    /**
     * @param list<TenantUser|Group> $principals
     *
     * @return list<TenantUser|Group>
     */
    private function uniquePrincipals(array $principals): array
    {
        $unique = [];
        foreach ($principals as $principal) {
            [$type, $id] = self::principal($principal);
            $unique[$type->value.'/'.$id] = $principal;
        }

        return array_values($unique);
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
