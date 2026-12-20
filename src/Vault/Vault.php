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
 * Cryptographic access: a user can decrypt an item only with a key share
 * sealed to the user or to a group the user belongs to right now. This is
 * the floor; which principals receive shares is decided by the access
 * control layer (milestone 0.3, part 3), which calls this service.
 *
 * Every change and every reveal of secrets is audited in the tenant's
 * chain; secret values never are.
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
        $existing = $this->entityManager->getRepository(Folder::class)->findOneBy(['owner' => $user, 'parentId' => null]);
        if (null !== $existing) {
            return $existing;
        }

        return $this->entityManager->wrapInTransaction(function () use ($user): Folder {
            $folder = new Folder($this->context->current(), self::PERSONAL_ROOT_NAME, null, $user, $this->clock->now());
            $this->entityManager->persist($folder);
            $this->entityManager->flush();
            $this->trail->recordTenantEvent('folder.created', $this->actor($user), ['personal' => true], 'folder', $folder->id());

            return $folder;
        });
    }

    public function createFolder(string $name, ?Folder $parent, TenantUser $author): Folder
    {
        return $this->entityManager->wrapInTransaction(function () use ($name, $parent, $author): Folder {
            $folder = new Folder($this->context->current(), $name, $parent, null, $this->clock->now());
            $this->entityManager->persist($folder);
            $this->entityManager->flush();
            $this->trail->recordTenantEvent('folder.created', $this->actor($author), ['name' => $folder->name(), 'parent' => $parent?->id()], 'folder', $folder->id());

            return $folder;
        });
    }

    /**
     * Creates an item with its first version. The data key is sealed to the
     * author and to every reader given.
     *
     * @param list<TenantUser|Group> $readers
     */
    public function createItem(Folder $folder, ItemType $type, ItemMetadata $metadata, SecretFields $secrets, TenantUser $author, array $readers = []): Item
    {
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
            $this->trail->recordTenantEvent('item.created', $this->actor($author), ['type' => $type->value, 'title' => $item->metadata()->title, 'folder' => $folder->id()], 'item', $item->id());

            return $item;
        });
    }

    /**
     * Saves new secrets as a new version (earlier versions stay readable).
     *
     * @throws NoAccess
     */
    public function saveSecrets(Item $item, SecretFields $secrets, TenantUser $author): ItemVersion
    {
        // Opened before the transaction: NoAccess inside wrapInTransaction()
        // would close the entity manager.
        $dataKey = $this->dataKey($item, $item->dataKeyVersion(), $author);

        return $this->entityManager->wrapInTransaction(function () use ($item, $secrets, $author, $dataKey): ItemVersion {
            $this->entityManager->lock($item, LockMode::PESSIMISTIC_WRITE);
            $version = $this->writeVersion($item, $dataKey, $secrets, $author);
            $item->recommendRotation(false);
            $this->entityManager->flush();
            $this->trail->recordTenantEvent('item.secrets_saved', $this->actor($author), ['version' => $version->version(), 'fields' => implode(',', $secrets->names())], 'item', $item->id());

            return $version;
        });
    }

    public function describe(Item $item, ItemMetadata $metadata, TenantUser $author): void
    {
        $this->entityManager->wrapInTransaction(function () use ($item, $metadata, $author): void {
            $item->describe($metadata, $this->clock->now());
            $this->entityManager->flush();
            $this->trail->recordTenantEvent('item.updated', $this->actor($author), ['title' => $item->metadata()->title], 'item', $item->id());
        });
    }

    /**
     * Decrypts the secrets of a version (default: the current one) for the
     * user. Audited, with the field names only.
     *
     * @throws NoAccess
     */
    public function reveal(Item $item, TenantUser $user, ?int $version = null): SecretFields
    {
        $itemVersion = $this->version($item, $version ?? $item->currentVersion());
        $dataKey = $this->dataKey($item, $itemVersion->dataKeyVersion(), $user);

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
     */
    public function grant(Item $item, TenantUser|Group $principal, TenantUser $grantor): void
    {
        $dataKey = $this->dataKey($item, $item->dataKeyVersion(), $grantor);
        $this->entityManager->wrapInTransaction(function () use ($item, $principal, $grantor, $dataKey): void {
            $this->entityManager->lock($item, LockMode::PESSIMISTIC_WRITE);
            [$type, $id] = self::principal($principal);
            if (null !== $this->shareFor($item, $item->dataKeyVersion(), $type, $id)) {
                return;
            }
            $this->share($item, $dataKey, $principal);
            $this->entityManager->flush();
            $this->trail->recordTenantEvent('item.shared', $this->actor($grantor), ['principal_type' => $type->value, 'principal' => $id], 'item', $item->id());
        });
    }

    /**
     * Removes every key share of the principal for the item and recommends
     * changing the secret (the principal may have seen it).
     */
    public function revoke(Item $item, TenantUser|Group $principal, TenantUser $actor): void
    {
        $this->entityManager->wrapInTransaction(function () use ($item, $principal, $actor): void {
            $this->entityManager->lock($item, LockMode::PESSIMISTIC_WRITE);
            [$type, $id] = self::principal($principal);
            $shares = $this->entityManager->getRepository(ItemKeyShare::class)->findBy(['item' => $item, 'principalType' => $type, 'principalId' => $id]);
            if ([] === $shares) {
                return;
            }
            foreach ($shares as $share) {
                $this->entityManager->remove($share);
            }
            $item->recommendRotation();
            $this->entityManager->flush();
            $this->trail->recordTenantEvent('item.unshared', $this->actor($actor), ['principal_type' => $type->value, 'principal' => $id], 'item', $item->id());
        });
    }

    /**
     * @return list<ItemVersion> newest first
     */
    public function history(Item $item): array
    {
        return $this->entityManager->getRepository(ItemVersion::class)->findBy(['item' => $item], ['version' => 'DESC']);
    }

    public function delete(Item $item, TenantUser $actor): void
    {
        $this->entityManager->wrapInTransaction(function () use ($item, $actor): void {
            $id = $item->id();
            $title = $item->metadata()->title;
            foreach ($this->history($item) as $version) {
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
            $this->trail->recordTenantEvent('item.deleted', $this->actor($actor), ['title' => $title], 'item', $id);
        });
    }

    /**
     * Deletes an empty folder (no items, no subfolders).
     *
     * @throws \InvalidArgumentException when the folder is a personal root or not empty
     */
    public function deleteFolder(Folder $folder, TenantUser $actor): void
    {
        if ($folder->isPersonalRoot()) {
            throw new \InvalidArgumentException('A personal root folder cannot be deleted.');
        }
        // Decided inside the transaction, reported outside it: an exception
        // inside wrapInTransaction() would close the entity manager.
        $deleted = $this->entityManager->wrapInTransaction(function () use ($folder, $actor): bool {
            $this->entityManager->lock($folder, LockMode::PESSIMISTIC_WRITE);
            if ([] !== $this->itemsIn($folder) || [] !== $this->subfolders($folder, 1)) {
                return false;
            }
            $id = $folder->id();
            $name = $folder->name();
            $this->entityManager->remove($folder);
            $this->entityManager->flush();
            $this->trail->recordTenantEvent('folder.deleted', $this->actor($actor), ['name' => $name], 'folder', $id);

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
        if ($folder->isPersonalRoot()) {
            throw new \InvalidArgumentException('A personal root folder cannot be moved.');
        }
        if ($parent?->owner() !== $folder->owner() || (null === $parent && null !== $folder->owner())) {
            throw new \InvalidArgumentException('Folders move only within the same personal or shared area.');
        }
        for ($ancestor = $parent, $depth = 0; null !== $ancestor; $ancestor = $this->parentOf($ancestor), ++$depth) {
            if ($ancestor->id() === $folder->id() || $depth > 256) {
                throw new \InvalidArgumentException('A folder cannot be moved into itself.');
            }
        }
        $this->entityManager->wrapInTransaction(function () use ($folder, $parent, $actor): void {
            $folder->setParent($parent);
            $this->entityManager->flush();
            $this->trail->recordTenantEvent('folder.moved', $this->actor($actor), ['parent' => $parent?->id()], 'folder', $folder->id());
        });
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
     * Opens the data key with the user's own share or a share of a group the
     * user belongs to now.
     *
     * @throws NoAccess
     */
    private function dataKey(Item $item, int $dataKeyVersion, TenantUser $user): SymmetricKey
    {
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
