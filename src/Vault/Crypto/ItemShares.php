<?php

declare(strict_types=1);

namespace Keystead\Vault\Crypto;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Access\AccessControlService;
use Keystead\Access\Permission;
use Keystead\Crypto\DecryptionFailed;
use Keystead\Crypto\SymmetricKey;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Group\AdministratorGroup;
use Keystead\Identity\Group\Group;
use Keystead\Identity\Principal\PrincipalKeys;
use Keystead\Identity\Principal\PrincipalType;
use Keystead\Tenancy\Domain\AdminVisibility;
use Keystead\Vault\Acl\AclPaths;
use Keystead\Vault\Domain\Item;
use Keystead\Vault\Domain\ItemAttachment;
use Keystead\Vault\Domain\ItemKeyShare;
use Psr\Clock\ClockInterface;

/**
 * Keeps an item's key shares in line with its ACLs (ADR 0019): a share for
 * every principal with an allowing entry on the item or any of its
 * folders, for the personal owner, and for the administrator group while
 * administrator visibility is "allow". A superset of who may read; the
 * access-control layer decides the rest.
 *
 * Callers run these methods inside their transaction, after the item row
 * is locked.
 */
final readonly class ItemShares
{
    public function __construct(
        private EntityManagerInterface $entityManager,
        private AclPaths $paths,
        private PrincipalKeys $principalKeys,
        private AdministratorGroup $administrators,
        private AccessControlService $access,
        private ClockInterface $clock,
    ) {
    }

    /**
     * Seals a new item's first data key.
     */
    public function sealNew(Item $item, SymmetricKey $dataKey): void
    {
        foreach ($this->desired($item) as $principal) {
            $this->seal($item, $dataKey, $principal);
        }
    }

    /**
     * Adds missing shares; when a principal lost access, replaces the data
     * key (sealed only to the remaining principals) and recommends changing
     * the secret.
     *
     * Never seals to nobody: when no principal would keep access, or no
     * existing share can be opened, nothing is changed and Refused is
     * returned (callers decide inside their transaction and throw after).
     */
    public function reseal(Item $item): ResealOutcome
    {
        $desired = [];
        foreach ($this->desired($item) as $principal) {
            $desired[self::key($principal)] = $principal;
        }
        if ([] === $desired) {
            return ResealOutcome::Refused;
        }
        $current = [];
        foreach ($this->entityManager->getRepository(ItemKeyShare::class)->findBy(['item' => $item, 'dataKeyVersion' => $item->dataKeyVersion()]) as $share) {
            $current[$share->principalType()->value.'/'.$share->principalId()] = $share;
        }

        $removed = array_diff_key($current, $desired);
        if ([] !== $removed) {
            // Attachments follow the current key (ADR 0032): their file keys
            // are re-wrapped, which needs the old key before shares go.
            $attachments = $this->entityManager->getRepository(ItemAttachment::class)->findBy(['item' => $item, 'dataKeyVersion' => $item->dataKeyVersion()]);
            $oldKey = null;
            if ([] !== $attachments) {
                $oldKey = $this->openWithAnyShare($item, array_values($current));
                if (null === $oldKey) {
                    return ResealOutcome::Refused;
                }
            }
            $oldVersion = $item->dataKeyVersion();
            foreach ($removed as $share) {
                foreach ($this->entityManager->getRepository(ItemKeyShare::class)->findBy(['item' => $item, 'principalType' => $share->principalType(), 'principalId' => $share->principalId()]) as $old) {
                    $this->entityManager->remove($old);
                }
            }
            // Later versions are sealed only to the remaining principals;
            // earlier ones stay under the old key, which they still hold.
            $item->nextDataKeyVersion();
            $newKey = SymmetricKey::generate();
            foreach ($desired as $principal) {
                $this->seal($item, $newKey, $principal);
            }
            if (null !== $oldKey) {
                foreach ($attachments as $attachment) {
                    try {
                        $fileKey = ItemCrypto::unwrapFileKey($oldKey, $item, $attachment->id(), $oldVersion, $attachment->wrappedKey());
                    } catch (DecryptionFailed) {
                        continue; // damaged: stays under the old key
                    }
                    $attachment->rewrap($item->dataKeyVersion(), ItemCrypto::wrapFileKey($newKey, $item, $attachment->id(), $item->dataKeyVersion(), $fileKey));
                }
            }
            $item->recommendRotation();

            return ResealOutcome::KeyReplaced;
        }

        $added = array_diff_key($desired, $current);
        if ([] === $added) {
            return ResealOutcome::Unchanged;
        }
        $dataKey = $this->openWithAnyShare($item, array_values($current));
        if (null === $dataKey) {
            return ResealOutcome::Refused;
        }
        foreach ($added as $principal) {
            $this->seal($item, $dataKey, $principal);
        }

        return ResealOutcome::SharesAdded;
    }

    /**
     * Whether at least one principal would hold the item's key.
     */
    public function hasReaders(Item $item): bool
    {
        return [] !== $this->desired($item);
    }

    /**
     * @return list<TenantUser|Group>
     */
    public function desired(Item $item): array
    {
        $path = $this->paths->forItem($item);
        $principals = [];
        if (null !== $path->personalOwnerId) {
            $owner = $this->entityManager->find(TenantUser::class, $path->personalOwnerId);
            if (null !== $owner) {
                $principals[PrincipalType::User->value.'/'.$owner->id()] = $owner;
            }
        } else {
            foreach ($path->levels as $entries) {
                foreach ($entries as $entry) {
                    $key = $entry->principalType->value.'/'.$entry->principalId;
                    if (isset($principals[$key]) || !$entry->level->atLeast(Permission::Read)) {
                        continue;
                    }
                    $principal = PrincipalType::Group === $entry->principalType
                        ? $this->entityManager->find(Group::class, $entry->principalId)
                        : $this->entityManager->find(TenantUser::class, $entry->principalId);
                    if (null !== $principal) {
                        $principals[$key] = $principal;
                    }
                }
            }
        }
        if (AdminVisibility::Allow === $this->access->administratorVisibility()) {
            $group = $this->administrators->get();
            $principals[PrincipalType::Group->value.'/'.$group->id()] = $group;
        }
        ksort($principals);

        return array_values($principals);
    }

    private function seal(Item $item, SymmetricKey $dataKey, TenantUser|Group $principal): void
    {
        [$type, $id] = self::principal($principal);
        $sealed = ItemCrypto::seal($dataKey, $this->principalKeys->publicKeyOf($principal), $item, $item->dataKeyVersion(), $type, $id);
        $this->entityManager->persist(new ItemKeyShare($item, $item->dataKeyVersion(), $type, $id, $sealed, $this->clock->now()));
    }

    /**
     * The data key of $dataKeyVersion opened with any principal's share,
     * for background jobs that act for no user (re-sealing, the password
     * health analysis, ADR 0040). Null when no share opens.
     */
    public function systemDataKey(Item $item, int $dataKeyVersion): ?SymmetricKey
    {
        return $this->openWithAnyShare($item, $this->entityManager->getRepository(ItemKeyShare::class)->findBy(['item' => $item, 'dataKeyVersion' => $dataKeyVersion]), $dataKeyVersion);
    }

    /**
     * Opens a data key (by default the current one) with the first share
     * whose principal still exists. Callers have already decided that the
     * change is allowed.
     *
     * @param list<ItemKeyShare> $shares
     */
    private function openWithAnyShare(Item $item, array $shares, ?int $dataKeyVersion = null): ?SymmetricKey
    {
        $dataKeyVersion ??= $item->dataKeyVersion();
        foreach ($shares as $share) {
            $principal = PrincipalType::Group === $share->principalType()
                ? $this->entityManager->find(Group::class, $share->principalId())
                : $this->entityManager->find(TenantUser::class, $share->principalId());
            if (null !== $principal) {
                try {
                    return ItemCrypto::open($this->principalKeys->keyPairOf($principal), $share->sealedKey(), $item, $dataKeyVersion, $share->principalType(), $share->principalId());
                } catch (DecryptionFailed) {
                    continue; // a damaged share; try the next one
                }
            }
        }

        return null;
    }

    private static function key(TenantUser|Group $principal): string
    {
        [$type, $id] = self::principal($principal);

        return $type->value.'/'.$id;
    }

    /**
     * @return array{PrincipalType, string}
     */
    private static function principal(TenantUser|Group $principal): array
    {
        return $principal instanceof Group ? [PrincipalType::Group, $principal->id()] : [PrincipalType::User, $principal->id()];
    }
}
