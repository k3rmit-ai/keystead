<?php

declare(strict_types=1);

namespace Keystead\Vault;

use Doctrine\DBAL\LockMode;
use Doctrine\ORM\EntityManagerInterface;
use Keystead\Access\AccessControlService;
use Keystead\Access\AclPath;
use Keystead\Access\Permission;
use Keystead\Audit\Actor;
use Keystead\Audit\ActorProvider;
use Keystead\Audit\ActorType;
use Keystead\Audit\AuditTrail;
use Keystead\Crypto\DecryptionFailed;
use Keystead\Crypto\SymmetricKey;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Group\Group;
use Keystead\Identity\Group\GroupInUse;
use Keystead\Identity\Group\Groups;
use Keystead\Identity\Group\GroupSource;
use Keystead\Identity\Principal\PrincipalKeys;
use Keystead\Identity\Principal\PrincipalType;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\TenantRepository;
use Keystead\Vault\Acl\AclPaths;
use Keystead\Vault\Crypto\ItemCrypto;
use Keystead\Vault\Crypto\ItemShares;
use Keystead\Vault\Crypto\ResealOutcome;
use Keystead\Vault\Domain\CustomFields;
use Keystead\Vault\Domain\Folder;
use Keystead\Vault\Domain\FolderAclEntry;
use Keystead\Vault\Domain\ImportedItem;
use Keystead\Vault\Domain\Item;
use Keystead\Vault\Domain\ItemAclEntry;
use Keystead\Vault\Domain\ItemAttachment;
use Keystead\Vault\Domain\ItemAttachmentContent;
use Keystead\Vault\Domain\ItemField;
use Keystead\Vault\Domain\ItemKeyShare;
use Keystead\Vault\Domain\ItemMetadata;
use Keystead\Vault\Domain\ItemType;
use Keystead\Vault\Domain\ItemVersion;
use Keystead\Vault\Domain\SecretFields;
use Keystead\Vault\Domain\Text;
use Keystead\Vault\Policy\PasswordPolicies;
use Keystead\Vault\Policy\PolicyViolation;
use Keystead\Vault\Scan\AttachmentScanner;
use Keystead\Vault\Scan\ScanResult;
use Psr\Clock\ClockInterface;
use Symfony\Component\DependencyInjection\Attribute\Autowire;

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

    /** Folder levels below the top, so paths stay cheap to resolve. */
    public const int MAX_DEPTH = 64;
    /** The secret field the password policy applies to (ADR 0039). */
    public const string POLICY_FIELD = 'password';

    /** Attachments per item (ADR 0032). */
    public const int MAX_ATTACHMENTS = 20;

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
        private ActorProvider $actors,
        private ClockInterface $clock,
        private ItemMarks $marks,
        private PasswordPolicies $policies,
        private AttachmentScanner $scanner,
        #[Autowire('%keystead.attachment_max_bytes%')]
        private int $attachmentMaxBytes = 10485760,
        #[Autowire('%keystead.attachment_quota_bytes%')]
        private int $attachmentQuotaBytes = 1073741824,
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
     * @throws RuleViolation             for a parent that no longer exists or is too deep
     * @throws \InvalidArgumentException for an invalid name
     */
    public function createFolder(string $name, ?Folder $parent, TenantUser $author): Folder
    {
        $this->assertSameTenant($author);
        $this->assertSameTenant($parent);
        // Validated here: an exception inside the transaction would close the entity manager.
        Text::singleLine($name, Folder::MAX_NAME_LENGTH, 'A folder name');
        if (null === $parent ? !$this->access->mayCreateTopLevelFolder($author) : !$this->allows($author, $this->paths->forFolder($parent), Permission::Manage)) {
            $this->deniedFolder($parent, $author, 'create_folder');
        }
        $folder = $this->entityManager->wrapInTransaction(function () use ($name, $parent, $author): Folder|string {
            $this->lockFolderTree();
            if (null !== $parent) {
                if (null === $this->entityManager->find(Folder::class, $parent->id())) {
                    return 'gone';
                }
                if (!$this->allows($author, $this->paths->forFolder($parent), Permission::Manage)) {
                    return 'denied';
                }
                if ($this->depthOf($parent) + 1 > self::MAX_DEPTH) {
                    return 'too_deep';
                }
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

        return match ($folder) {
            'gone' => throw new RuleViolation(RuleViolation::GONE, 'The parent folder no longer exists.'),
            'too_deep' => throw new RuleViolation(RuleViolation::TOO_DEEP, \sprintf('Folders nest at most %d levels deep.', self::MAX_DEPTH)),
            'denied' => $this->deniedFolder($parent, $author, 'create_folder'),
            default => $folder,
        };
    }

    /**
     * Deletes an empty folder (no items, no subfolders).
     *
     * @throws NoAccess
     * @throws RuleViolation when the folder is a personal root or not empty
     */
    public function deleteFolder(Folder $folder, TenantUser $actor): void
    {
        $this->assertSameTenant($folder);
        if ($folder->isPersonalRoot()) {
            throw new RuleViolation(RuleViolation::PERSONAL_ROOT, 'A personal root folder cannot be deleted.');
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
            throw new RuleViolation(RuleViolation::NOT_EMPTY, 'Only empty folders can be deleted.');
        }
    }

    /**
     * Moves a folder below another one (or to the top), within the same
     * personal or shared area and never into its own subtree. The items
     * below inherit other ACLs afterwards, so their key shares are renewed.
     *
     * @throws NoAccess
     * @throws RuleViolation
     */
    public function moveFolder(Folder $folder, ?Folder $parent, TenantUser $actor): void
    {
        $this->assertSameTenant($folder);
        $this->assertSameTenant($parent);
        if ($folder->isPersonalRoot()) {
            throw new RuleViolation(RuleViolation::PERSONAL_ROOT, 'A personal root folder cannot be moved.');
        }
        if ($parent?->owner() !== $folder->owner() || (null === $parent && null !== $folder->owner())) {
            throw new RuleViolation(RuleViolation::OTHER_AREA, 'Folders move only within the same personal or shared area.');
        }
        $mayLeave = $this->allows($actor, $this->paths->forFolder($folder), Permission::Manage);
        $mayEnter = null === $parent ? $this->access->mayCreateTopLevelFolder($actor) : $this->allows($actor, $this->paths->forFolder($parent), Permission::Manage);
        if (!$mayLeave || !$mayEnter) {
            $this->deniedFolder($folder, $actor, 'move_folder');
        }
        // The cycle check runs under the tenant's folder-tree lock, so two
        // concurrent moves cannot both pass it.
        $outcome = $this->entityManager->wrapInTransaction(function () use ($folder, $parent, $actor): string {
            $this->lockFolderTree();
            // Re-checked under the lock: a concurrent change may have revoked it.
            $mayLeave = $this->allows($actor, $this->paths->forFolder($folder), Permission::Manage);
            $mayEnter = null === $parent ? $this->access->mayCreateTopLevelFolder($actor) : $this->allows($actor, $this->paths->forFolder($parent), Permission::Manage);
            if (!$mayLeave || !$mayEnter) {
                return 'denied';
            }
            for ($ancestor = $parent, $depth = 0; null !== $ancestor; $ancestor = $this->parentOf($ancestor), ++$depth) {
                if ($ancestor->id() === $folder->id() || $depth > self::MAX_DEPTH) {
                    return 'cycle';
                }
            }
            if ((null === $parent ? 0 : $this->depthOf($parent) + 1) + $this->heightOf($folder) > self::MAX_DEPTH) {
                return 'too_deep';
            }
            $oldParent = $this->parentOf($folder);
            $folder->setParent($parent);
            // A folder moved to the top is managed by whoever moved it, like
            // a newly created one; otherwise nobody might manage it.
            $added = null;
            if (null === $parent && [] === array_filter($this->paths->folderEntries($folder), static fn (FolderAclEntry $e): bool => Permission::Manage === $e->level())) {
                $added = new FolderAclEntry($folder, PrincipalType::User, $actor->id(), Permission::Manage, $this->clock->now());
                $this->entityManager->persist($added);
            }
            $this->entityManager->flush();
            $items = $this->itemsBelow($folder);
            if (!$this->allHaveReaders($items)) {
                $folder->setParent($oldParent);
                if (null !== $added) {
                    $this->entityManager->remove($added);
                }
                $this->entityManager->flush();

                return 'orphan';
            }
            $this->resealItems($items, $this->actor($actor));
            $this->trail->recordTenantEvent('folder.moved', $this->actor($actor), ['parent' => $parent?->id()], 'folder', $folder->id());

            return 'moved';
        });
        match ($outcome) {
            'denied' => $this->deniedFolder($folder, $actor, 'move_folder'),
            'cycle' => throw new RuleViolation(RuleViolation::CYCLE, 'A folder cannot be moved into itself.'),
            'too_deep' => throw new RuleViolation(RuleViolation::TOO_DEEP, \sprintf('Folders nest at most %d levels deep.', self::MAX_DEPTH)),
            'orphan' => throw new RuleViolation(RuleViolation::ORPHAN, 'After this move nobody could read some items; give someone access first.'),
            default => null,
        };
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
    public function createItem(Folder $folder, ItemType $type, ItemMetadata $metadata, SecretFields $secrets, TenantUser $author, bool $policyConfirmed = false): Item
    {
        $this->assertSameTenant($folder);
        if (!$this->allows($author, $this->paths->forFolder($folder), Permission::Write)) {
            $this->deniedFolder($folder, $author, 'create_item');
        }
        $this->policies->check($folder, $secrets->get(self::POLICY_FIELD) ?? '', $policyConfirmed);

        $item = $this->entityManager->wrapInTransaction(function () use ($folder, $type, $metadata, $secrets, $author): ?Item {
            // Under the tree lock, so a concurrent ACL change or move cannot
            // re-seal the folder's items without this one.
            $this->lockFolderTree();
            if (null === $this->entityManager->find(Folder::class, $folder->id()) || !$this->allows($author, $this->paths->forFolder($folder), Permission::Write)) {
                return null;
            }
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

        return $item ?? $this->deniedFolder($folder, $author, 'create_item');
    }

    /**
     * Creates the items of an import below $target in one transaction: all
     * of them or none. Folder paths become new subfolders (never merged
     * into existing ones, so no foreign ACL decides where items land);
     * that needs manage on the target, items alone need write.
     *
     * Audited like single creations, plus one vault.imported event with
     * $summary (counts and format only, never names).
     *
     * @param list<ImportedItem>                  $items
     * @param array<string, string|int|bool|null> $summary
     *
     * @return array{items: int, folders: int}
     *
     * @throws NoAccess
     * @throws RuleViolation for a target that no longer exists or paths too deep
     */
    public function import(Folder $target, array $items, TenantUser $author, array $summary): array
    {
        $this->assertSameTenant($author);
        $this->assertSameTenant($target);
        $height = max([0, ...array_map(static fn (ImportedItem $item): int => \count($item->path), $items)]);
        $needed = $height > 0 ? Permission::Manage : Permission::Write;
        if (!$this->allows($author, $this->paths->forFolder($target), $needed)) {
            $this->deniedFolder($target, $author, 'import');
        }

        $outcome = $this->entityManager->wrapInTransaction(function () use ($target, $items, $author, $summary, $height, $needed): array|string {
            $this->lockFolderTree();
            if (null === $this->entityManager->find(Folder::class, $target->id())) {
                return 'gone';
            }
            if (!$this->allows($author, $this->paths->forFolder($target), $needed)) {
                return 'denied';
            }
            if ($this->depthOf($target) + $height > self::MAX_DEPTH) {
                return 'too_deep';
            }
            $actor = $this->actor($author);
            $now = $this->clock->now();
            /** @var array<string, Folder> $folders path (names joined by "\0") => folder */
            $folders = [];
            $created = 0;
            foreach ($items as $index => $imported) {
                $folder = $target;
                $key = '';
                foreach ($imported->path as $name) {
                    $key .= "\0".$name;
                    if (!isset($folders[$key])) {
                        $folders[$key] = new Folder($this->context->current(), $name, $folder, null, $now);
                        $this->entityManager->persist($folders[$key]);
                        // Flushed at once: the key shares below read the folder chain.
                        $this->entityManager->flush();
                        $this->trail->recordTenantEvent('folder.created', $actor, ['parent' => $folder->id(), 'import' => true], 'folder', $folders[$key]->id());
                    }
                    $folder = $folders[$key];
                }
                $item = new Item($this->context->current(), $folder, $imported->type, $imported->metadata, $now);
                $this->entityManager->persist($item);
                $dataKey = SymmetricKey::generate();
                $this->writeVersion($item, $dataKey, $imported->secrets, $author);
                $this->shares->sealNew($item, $dataKey);
                $this->trail->recordTenantEvent('item.created', $actor, ['type' => $imported->type->value, 'folder' => $folder->id(), 'import' => true], 'item', $item->id());
                ++$created;
                if (0 === $index % 50) {
                    $this->entityManager->flush();
                }
            }
            $this->entityManager->flush();
            $result = ['items' => $created, 'folders' => \count($folders)];
            $this->trail->recordTenantEvent('vault.imported', $actor, [...$summary, ...$result], 'folder', $target->id());

            return $result;
        });

        return match ($outcome) {
            'gone' => throw new RuleViolation(RuleViolation::GONE, 'The target folder no longer exists.'),
            'too_deep' => throw new RuleViolation(RuleViolation::TOO_DEEP, \sprintf('Folders nest at most %d levels deep.', self::MAX_DEPTH)),
            'denied' => $this->deniedFolder($target, $author, 'import'),
            default => $outcome,
        };
    }

    /**
     * Saves new secrets as a new version (earlier versions stay readable).
     * Clears a rotation recommendation: the secret has been changed.
     *
     * @throws NoAccess
     */
    public function saveSecrets(Item $item, SecretFields $secrets, TenantUser $author): ItemVersion
    {
        $version = $this->writeSecrets($item, $secrets, $author, null, null);
        \assert(null !== $version);

        return $version;
    }

    /**
     * Saves an edit made in a form that shows only some fields: fields
     * outside $managed are carried over from the current version, empty
     * managed fields are dropped. Writes no version when nothing changed,
     * and refuses (RuleViolation::CHANGED) when the item is no longer at
     * $expectedVersion, checked under the item lock.
     *
     * @param list<string> $managed field names the form edits
     *
     * @return ItemVersion|null the new version, null when nothing changed
     *
     * @throws NoAccess
     * @throws RuleViolation when someone saved in the meantime
     */
    public function saveSecretsIfChanged(Item $item, SecretFields $secrets, TenantUser $author, array $managed, int $expectedVersion, bool $policyConfirmed = false): ?ItemVersion
    {
        return $this->writeSecrets($item, $secrets, $author, $managed, $expectedVersion, null, $policyConfirmed);
    }

    /**
     * The password of the newest versions of $item, newest first, for the
     * password health analysis (ADR 0040): opened with any principal's
     * share, by the background worker, for no user. Not audited, because
     * nobody sees the values; the analysis keeps only derived values.
     * Versions whose key no share opens are left out.
     *
     * @return list<array{version: int, at: \DateTimeImmutable, password: string}>
     */
    public function passwordsForAnalysis(Item $item, int $maxVersions): array
    {
        $this->assertSameTenant($item);
        $versions = $this->entityManager->getRepository(ItemVersion::class)->findBy(['item' => $item], ['version' => 'DESC'], $maxVersions);
        $keys = [];
        $passwords = [];
        foreach ($versions as $version) {
            $keyVersion = $version->dataKeyVersion();
            $keys[$keyVersion] ??= $this->shares->systemDataKey($item, $keyVersion) ?? false;
            if (false === $keys[$keyVersion]) {
                continue;
            }
            $fields = $this->decryptFields($item, $version, $keys[$keyVersion]);
            $passwords[] = ['version' => $version->version(), 'at' => $version->createdAt(), 'password' => $fields[self::POLICY_FIELD] ?? ''];
        }

        return $passwords;
    }

    /**
     * Makes the secrets of an earlier version the new current version
     * (nothing is overwritten; the history keeps every version). Needs
     * write access and a share that opens the old version's data key;
     * refused (RuleViolation::CHANGED) when the item is no longer at
     * $expectedVersion, checked under the item lock.
     *
     * @throws NoAccess
     * @throws RuleViolation for an unknown or the current version, or when someone saved in the meantime
     */
    public function restoreVersion(Item $item, int $version, TenantUser $author, int $expectedVersion): ItemVersion
    {
        $this->requirePermission($item, $author, Permission::Write, 'restore');
        if ($version === $item->currentVersion()) {
            throw new RuleViolation(RuleViolation::NO_VERSION, 'This is the current version.');
        }
        $old = $this->version($item, $version);
        $dataKey = $this->tryDataKey($item, $old->dataKeyVersion(), $author) ?? $this->denied($item, $author, 'restore');
        $restored = $this->writeSecrets($item, new SecretFields($this->decryptFields($item, $old, $dataKey)), $author, null, $expectedVersion, $version);
        \assert(null !== $restored);

        return $restored;
    }

    /**
     * @throws NoAccess
     */
    public function describe(Item $item, ItemMetadata $metadata, TenantUser $author): void
    {
        $this->requirePermission($item, $author, Permission::Write, 'describe');
        $done = $this->entityManager->wrapInTransaction(function () use ($item, $metadata, $author): bool {
            if (!$this->stillAllowed($item, $author, Permission::Write)) {
                return false;
            }
            $item->describe($metadata, $this->clock->now());
            $this->entityManager->flush();
            $this->trail->recordTenantEvent('item.updated', $this->actor($author), [], 'item', $item->id());

            return true;
        });
        if (!$done) {
            $this->denied($item, $author, 'describe');
        }
    }

    /**
     * Decrypts the secrets of a version (default: the current one) for the
     * user. Audited, with the field names only; refusals are audited too.
     *
     * @throws NoAccess
     * @throws RuleViolation for a version that does not exist
     */
    public function reveal(Item $item, TenantUser $user, ?int $version = null): SecretFields
    {
        $this->requirePermission($item, $user, Permission::Read, 'reveal');
        $itemVersion = $this->version($item, $version ?? $item->currentVersion());
        $dataKey = $this->tryDataKey($item, $itemVersion->dataKeyVersion(), $user) ?? $this->denied($item, $user, 'reveal');

        $secrets = new SecretFields($this->decryptFields($item, $itemVersion, $dataKey));
        $this->trail->recordTenantEvent('item.secrets_revealed', $this->actor($user), self::auditedFields($item, $secrets, ['version' => $itemVersion->version()]), 'item', $item->id());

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
     * @throws RuleViolation for a personal folder, another tenant, or removing the last manager
     */
    public function setAccess(Folder|Item $target, TenantUser|Group $principal, ?Permission $level, TenantUser $actor): void
    {
        $this->assertSameTenant($principal);
        $this->assertSameTenant($target);
        if ($principal instanceof Group && GroupSource::System === $principal->source()) {
            throw new RuleViolation(RuleViolation::SYSTEM_GROUP, 'The administrator group gets access through the administrator visibility setting, not through rules.');
        }
        $path = $target instanceof Item ? $this->paths->forItem($target) : $this->paths->forFolder($target);
        if (null !== $path->personalOwnerId) {
            throw new RuleViolation(RuleViolation::PERSONAL, 'Personal folders and their items take no access rules.');
        }
        $own = $this->access->permission($actor, $path);
        if (!$own->atLeast(Permission::Manage) || (null !== $level && !$own->atLeast($level))) {
            $target instanceof Item ? $this->denied($target, $actor, 'set_access') : $this->deniedFolder($target, $actor, 'set_access');
        }
        [$type, $id] = self::principal($principal);

        $outcome = $this->entityManager->wrapInTransaction(function () use ($target, $type, $id, $level, $actor): string {
            $this->lockFolderTree();
            $own = $this->access->permission($actor, $target instanceof Item ? $this->paths->forItem($target) : $this->paths->forFolder($target));
            if (!$own->atLeast(Permission::Manage)) {
                return 'denied';
            }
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
            $added = null;
            if (null === $level) {
                $this->entityManager->remove($existing); // not null: removing nothing returned "unchanged" above
            } elseif (null !== $existing) {
                $existing->change($level, $this->clock->now());
            } else {
                $added = $target instanceof Item
                    ? new ItemAclEntry($target, $type, $id, $level, $this->clock->now())
                    : new FolderAclEntry($target, $type, $id, $level, $this->clock->now());
                $this->entityManager->persist($added);
            }
            $this->entityManager->flush();
            $items = $target instanceof Item ? [$target] : $this->itemsBelow($target);
            if (!$this->allHaveReaders($items)) {
                // Undo: never leave an item that nobody can decrypt.
                // Without $added there was an existing entry, so $from is set.
                if (null !== $added) {
                    $this->entityManager->remove($added);
                } elseif (null === $level) {
                    $this->entityManager->persist($target instanceof Item
                        ? new ItemAclEntry($target, $type, $id, $from, $this->clock->now())
                        : new FolderAclEntry($target, $type, $id, $from, $this->clock->now()));
                } elseif (null !== $from) {
                    $existing->change($from, $this->clock->now());
                }
                $this->entityManager->flush();

                return 'orphan';
            }
            $this->resealItems($items, $this->actor($actor));
            $kind = $target instanceof Item ? 'item' : 'folder';
            $this->trail->recordTenantEvent($kind.'.access_changed', $this->actor($actor), ['principal_type' => $type->value, 'principal' => $id, 'from' => $from?->value, 'to' => $level?->value], $kind, $target->id());

            return 'changed';
        });
        if (\in_array($outcome, ['last_manager', 'orphan'], true)) {
            $kind = $target instanceof Item ? 'item' : 'folder';
            $this->trail->recordTenantEvent($kind.'.access_change_refused', $this->actor($actor), ['principal_type' => $type->value, 'principal' => $id, 'reason' => $outcome], $kind, $target->id());
        }
        match ($outcome) {
            'denied' => $target instanceof Item ? $this->denied($target, $actor, 'set_access') : $this->deniedFolder($target, $actor, 'set_access'),
            'last_manager' => throw new RuleViolation(RuleViolation::LAST_MANAGER, 'A top-level folder keeps at least one entry with manage.'),
            'orphan' => throw new RuleViolation(RuleViolation::ORPHAN, 'After this change nobody could read some items; give someone else access first.'),
            default => null,
        };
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
        $done = $this->entityManager->wrapInTransaction(function () use ($item, $actor): bool {
            if (!$this->stillAllowed($item, $actor, Permission::Manage)) {
                return false;
            }
            $id = $item->id();
            $this->purgeItem($item);
            $this->entityManager->flush();
            $this->trail->recordTenantEvent('item.deleted', $this->actor($actor), [], 'item', $id);

            return true;
        });
        if (!$done) {
            $this->denied($item, $actor, 'delete');
        }
    }

    /**
     * The item's attachments with their decrypted names (ADR 0032); needs
     * read access. Names that cannot be decrypted read as null.
     *
     * @return list<array{attachment: ItemAttachment, name: ?string}>
     *
     * @throws NoAccess
     */
    public function attachments(Item $item, TenantUser $user): array
    {
        $this->requirePermission($item, $user, Permission::Read, 'list_attachments');
        $attachments = $this->entityManager->getRepository(ItemAttachment::class)->findBy(['item' => $item], ['createdAt' => 'ASC', 'id' => 'ASC']);
        $keys = [];
        $list = [];
        foreach ($attachments as $attachment) {
            $version = $attachment->dataKeyVersion();
            if (!\array_key_exists($version, $keys)) {
                $keys[$version] = $this->tryDataKey($item, $version, $user);
            }
            $name = null;
            $dataKey = $keys[$version];
            if (null !== $dataKey) {
                try {
                    $fileKey = ItemCrypto::unwrapFileKey($dataKey, $item, $attachment->id(), $version, $attachment->wrappedKey());
                    $name = ItemCrypto::decryptAttachment($fileKey, $item, $attachment->id(), 'name', $attachment->encryptedName());
                } catch (DecryptionFailed) {
                    $name = null;
                }
            }
            $list[] = ['attachment' => $attachment, 'name' => $name];
        }

        return $list;
    }

    /**
     * Adds a file to the item, encrypted under a new file key wrapped with
     * the item's current data key. Limits per file, per item and per
     * tenant are checked under the locks.
     *
     * Before that the content is scanned for malware where a scanner is
     * configured (ADR 0046): a finding refuses the file; an unreachable
     * scanner refuses it too, unless the tenant accepts unscanned files.
     *
     * @throws NoAccess
     * @throws RuleViolation TOO_LARGE, TOO_MANY, QUOTA, INFECTED or SCANNER_UNAVAILABLE
     */
    public function addAttachment(Item $item, string $filename, #[\SensitiveParameter] string $content, TenantUser $author): ItemAttachment
    {
        $this->requirePermission($item, $author, Permission::Write, 'add_attachment');
        $size = \strlen($content);
        if ($size > $this->attachmentMaxBytes) {
            throw new RuleViolation(RuleViolation::TOO_LARGE, 'The file is too large.');
        }
        $name = self::attachmentName($filename);
        $scanStatus = $this->scanAttachment($item, $content, $author);
        $outcome = $this->entityManager->wrapInTransaction(function () use ($item, $name, $content, $size, $author, $scanStatus): ItemAttachment|string {
            // The tenant lock serialises the quota check; the item lock and
            // the stored rules decide the permission as it is now.
            $this->lockFolderTree();
            if (!$this->stillAllowed($item, $author, Permission::Write)) {
                return 'denied';
            }
            if (\count($this->entityManager->getRepository(ItemAttachment::class)->findBy(['item' => $item])) >= self::MAX_ATTACHMENTS) {
                return RuleViolation::TOO_MANY;
            }
            $used = $this->entityManager->getConnection()->fetchOne('SELECT COALESCE(SUM(size_bytes), 0) FROM item_attachments WHERE tenant_id = ?', [$item->tenantId()->value]);
            if ((is_numeric($used) ? (int) $used : 0) + $size > $this->attachmentQuotaBytes) {
                return RuleViolation::QUOTA;
            }
            $dataKey = $this->tryDataKey($item, $item->dataKeyVersion(), $author);
            if (null === $dataKey) {
                return 'denied';
            }
            $id = ItemAttachment::newId();
            $fileKey = SymmetricKey::generate();
            $attachment = new ItemAttachment(
                $id,
                $item,
                $item->dataKeyVersion(),
                ItemCrypto::wrapFileKey($dataKey, $item, $id, $item->dataKeyVersion(), $fileKey),
                ItemCrypto::encryptAttachment($fileKey, $item, $id, 'name', $name),
                $size,
                $author->id(),
                $this->clock->now(),
            );
            $attachment->markScan($scanStatus);
            $this->entityManager->persist($attachment);
            $this->entityManager->persist(new ItemAttachmentContent($attachment, ItemCrypto::encryptAttachment($fileKey, $item, $id, 'content', $content)));
            $this->entityManager->flush();
            $this->trail->recordTenantEvent('item.attachment_added', $this->actor($author), ['attachment' => $id, 'size' => $size, 'scan' => $scanStatus], 'item', $item->id());

            return $attachment;
        });

        return match ($outcome) {
            'denied' => $this->denied($item, $author, 'add_attachment'),
            RuleViolation::TOO_MANY => throw new RuleViolation(RuleViolation::TOO_MANY, 'The item has the most attachments allowed.'),
            RuleViolation::QUOTA => throw new RuleViolation(RuleViolation::QUOTA, 'The attachment quota of the tenant is used up.'),
            default => $outcome,
        };
    }

    /**
     * The scan status for a new attachment, or a refusal (audited as
     * item.attachment_rejected, with the signature name for a finding).
     *
     * @throws RuleViolation INFECTED or SCANNER_UNAVAILABLE
     */
    private function scanAttachment(Item $item, #[\SensitiveParameter] string $content, TenantUser $author): string
    {
        $result = $this->scanner->scan($content);
        if (ScanResult::OFF === $result->outcome) {
            return 'none';
        }
        if (ScanResult::CLEAN === $result->outcome) {
            return 'clean';
        }
        if (ScanResult::UNAVAILABLE === $result->outcome && true === $this->tenants->find($item->tenantId())?->acceptUnscanned()) {
            return 'unscanned';
        }
        $infected = ScanResult::INFECTED === $result->outcome;
        $this->trail->recordTenantEvent('item.attachment_rejected', $this->actor($author), ['reason' => $infected ? 'infected' : 'scanner_unavailable', 'finding' => $result->detail], 'item', $item->id());

        throw $infected ? new RuleViolation(RuleViolation::INFECTED, 'The file contains malware.') : new RuleViolation(RuleViolation::SCANNER_UNAVAILABLE, 'The malware scanner is not reachable.');
    }

    /**
     * Decrypts an attachment for download; audited.
     *
     * @return array{name: string, content: string}
     *
     * @throws NoAccess
     * @throws RuleViolation GONE for an attachment the item does not have
     */
    public function openAttachment(Item $item, string $attachmentId, TenantUser $user): array
    {
        $this->requirePermission($item, $user, Permission::Read, 'download_attachment');
        $attachment = $this->attachmentOf($item, $attachmentId);
        $dataKey = $this->tryDataKey($item, $attachment->dataKeyVersion(), $user) ?? $this->denied($item, $user, 'download_attachment');
        $content = $this->entityManager->find(ItemAttachmentContent::class, $attachment)
            ?? throw new \RuntimeException(\sprintf('The content of attachment %s is missing.', $attachment->id()));
        try {
            $fileKey = ItemCrypto::unwrapFileKey($dataKey, $item, $attachment->id(), $attachment->dataKeyVersion(), $attachment->wrappedKey());
            $name = ItemCrypto::decryptAttachment($fileKey, $item, $attachment->id(), 'name', $attachment->encryptedName());
            $plaintext = ItemCrypto::decryptAttachment($fileKey, $item, $attachment->id(), 'content', $content->encryptedContent());
        } catch (DecryptionFailed $e) {
            throw new \RuntimeException(\sprintf('Attachment %s is damaged.', $attachment->id()), 0, $e);
        }
        $this->trail->recordTenantEvent('item.attachment_downloaded', $this->actor($user), ['attachment' => $attachment->id()], 'item', $item->id());

        return ['name' => $name, 'content' => $plaintext];
    }

    /**
     * @throws NoAccess
     * @throws RuleViolation GONE
     */
    public function deleteAttachment(Item $item, string $attachmentId, TenantUser $user): void
    {
        $this->requirePermission($item, $user, Permission::Write, 'delete_attachment');
        $attachment = $this->attachmentOf($item, $attachmentId);
        $done = $this->entityManager->wrapInTransaction(function () use ($item, $attachment, $user): bool {
            if (!$this->stillAllowed($item, $user, Permission::Write)) {
                return false;
            }
            $id = $attachment->id();
            $this->removeAttachment($attachment);
            $this->entityManager->flush();
            $this->trail->recordTenantEvent('item.attachment_deleted', $this->actor($user), ['attachment' => $id], 'item', $item->id());

            return true;
        });
        if (!$done) {
            $this->denied($item, $user, 'delete_attachment');
        }
    }

    /**
     * Bytes of attachments the current tenant stores, its quota and the
     * largest file allowed.
     *
     * @return array{used: int, quota: int, max_file: int}
     */
    public function attachmentUsage(): array
    {
        $used = $this->entityManager->getConnection()->fetchOne('SELECT COALESCE(SUM(size_bytes), 0) FROM item_attachments WHERE tenant_id = ?', [$this->context->current()->value]);

        return ['used' => is_numeric($used) ? (int) $used : 0, 'quota' => $this->attachmentQuotaBytes, 'max_file' => $this->attachmentMaxBytes];
    }

    /**
     * Field names for the audit log: template fields and custom field
     * positions by name (never labels); other names, which earlier imports
     * took from the exported file, only as a count.
     *
     * @param array<string, scalar|null> $context
     *
     * @return array<string, scalar|null>
     */
    private static function auditedFields(Item $item, SecretFields $secrets, array $context): array
    {
        $template = $item->type()->template();
        $named = [];
        $others = 0;
        foreach ($secrets->names() as $name) {
            if (null !== $template->field($name) || CustomFields::LAYOUT === $name || 1 === preg_match('/^custom_[0-9]+$/D', $name)) {
                $named[] = $name;
            } else {
                ++$others;
            }
        }

        return $context + ['fields' => implode(',', $named)] + (0 === $others ? [] : ['other_fields' => $others]);
    }

    private function attachmentOf(Item $item, string $attachmentId): ItemAttachment
    {
        return $this->entityManager->getRepository(ItemAttachment::class)->findOneBy(['id' => $attachmentId, 'item' => $item])
            ?? throw new RuleViolation(RuleViolation::GONE, 'No such attachment.');
    }

    private function removeAttachment(ItemAttachment $attachment): void
    {
        // Without loading the content (up to the file limit) into memory.
        $this->entityManager->createQueryBuilder()
            ->delete(ItemAttachmentContent::class, 'c')
            ->where('c.attachment = :attachment')
            ->setParameter('attachment', $attachment->id())
            ->getQuery()
            ->execute();
        $this->entityManager->remove($attachment);
    }

    /**
     * A file name for display and download: the last path segment, without
     * control characters, at most 255 characters.
     */
    private static function attachmentName(string $filename): string
    {
        $name = basename(str_replace('\\', '/', $filename));
        $name = trim((string) preg_replace('/[\p{Cc}\p{Cf}]+/u', '', mb_check_encoding($name, 'UTF-8') ? $name : ''));
        $name = mb_substr($name, 0, ItemAttachment::MAX_NAME_LENGTH);

        return '' === $name || '.' === $name || '..' === $name ? 'attachment' : $name;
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
     * @return array{changed: int, refused: list<string>} refused: ids of items left as they were
     */
    public function resealAll(): array
    {
        $actor = $this->actors->current();
        $changed = 0;
        $refused = [];
        foreach ($this->entityManager->getRepository(Item::class)->findBy([], ['id' => 'ASC']) as $item) {
            $outcome = $this->entityManager->wrapInTransaction(function () use ($item, $actor): ResealOutcome {
                $this->lockFolderTree();

                return $this->resealItem($item, $actor);
            });
            if (ResealOutcome::Refused === $outcome) {
                $refused[] = $item->id();
            } elseif ($outcome->changed()) {
                ++$changed;
            }
        }
        $this->trail->recordTenantEvent('vault.resealed', $actor, ['changed' => $changed, 'refused' => \count($refused)]);

        return ['changed' => $changed, 'refused' => $refused];
    }

    /**
     * Removes every access rule of a group that is being deleted and renews
     * the key shares of the items it could read, inside the caller's
     * transaction (GroupDeleting). Nothing is changed, and the reason is
     * returned, when items would be left that nobody can read or a
     * top-level folder would be left without a manager.
     *
     * @return GroupInUse::*|null
     */
    public function forgetGroup(Group $group, Actor $actor): ?string
    {
        $this->assertSameTenant($group);
        $this->lockFolderTree();

        return $this->forgetPrincipal(PrincipalType::Group, $group->id(), $actor);
    }

    /**
     * Removes a user who is being deleted from the vault, inside the
     * caller's transaction (UserDeleting): the user's personal folders and
     * their items are deleted, the user's access rules removed and the items
     * they covered re-sealed for the remaining readers. Nothing is changed,
     * and the reason is returned, when items would be left that nobody can
     * read or a top-level folder would be left without a manager.
     *
     * @return GroupInUse::*|null the same reasons as for groups
     */
    public function forgetUser(TenantUser $user, Actor $actor): ?string
    {
        $this->assertSameTenant($user);
        $this->lockFolderTree();
        $refusal = $this->forgetPrincipal(PrincipalType::User, $user->id(), $actor);
        if (null !== $refusal) {
            return $refusal;
        }
        $deleted = 0;
        foreach ($this->entityManager->getRepository(Folder::class)->findBy(['owner' => $user, 'parentId' => null]) as $root) {
            $folders = [];
            $pending = [$root];
            while ([] !== $pending) {
                $current = array_shift($pending);
                $folders[] = $current;
                foreach ($this->itemsIn($current) as $item) {
                    $this->purgeItem($item);
                    ++$deleted;
                }
                array_push($pending, ...$this->subfolders($current));
            }
            foreach (array_reverse($folders) as $folder) {
                $this->entityManager->remove($folder);
            }
        }
        // Shares the user still holds (none expected once the rules are gone).
        $left = [];
        foreach ($this->entityManager->getRepository(ItemKeyShare::class)->findBy(['principalType' => PrincipalType::User, 'principalId' => $user->id()]) as $share) {
            $left[$share->item()->id()] = $share->item();
            $this->entityManager->remove($share);
        }
        $this->entityManager->flush();
        if (!$this->allHaveReaders(array_values($left))) {
            return GroupInUse::ORPHAN;
        }
        if ($deleted > 0) {
            $this->trail->recordTenantEvent('vault.personal_items_deleted', $actor, ['items' => $deleted], 'user', $user->id());
        }

        return null;
    }

    /**
     * Removes every access rule of a principal and renews the key shares of
     * the items it could read; refuses (and changes nothing) when items
     * would be left that nobody can read or a top-level folder without a
     * manager. Needs the folder tree lock.
     *
     * @return GroupInUse::*|null
     */
    private function forgetPrincipal(PrincipalType $type, string $principalId, Actor $actor): ?string
    {
        $criteria = ['principalType' => $type, 'principalId' => $principalId];
        $folderEntries = $this->entityManager->getRepository(FolderAclEntry::class)->findBy($criteria);
        $itemEntries = $this->entityManager->getRepository(ItemAclEntry::class)->findBy($criteria);
        if ([] === $folderEntries && [] === $itemEntries) {
            return null;
        }
        $items = [];
        foreach ($folderEntries as $entry) {
            $folder = $entry->folder();
            if (null === $folder->parentId() && Permission::Manage === $entry->level()) {
                $otherManagers = array_filter(
                    $this->paths->folderEntries($folder),
                    static fn (FolderAclEntry $other): bool => $other !== $entry && Permission::Manage === $other->level(),
                );
                if ([] === $otherManagers) {
                    return GroupInUse::LAST_MANAGER;
                }
            }
            foreach ($this->itemsBelow($folder) as $item) {
                $items[$item->id()] = $item;
            }
        }
        foreach ($itemEntries as $entry) {
            $items[$entry->item()->id()] = $entry->item();
        }
        foreach ([...$folderEntries, ...$itemEntries] as $entry) {
            $this->entityManager->remove($entry);
        }
        $this->entityManager->flush();
        if (!$this->allHaveReaders(array_values($items))) {
            // Undo: never leave an item that nobody can decrypt.
            foreach ($folderEntries as $entry) {
                $this->entityManager->persist(new FolderAclEntry($entry->folder(), $type, $principalId, $entry->level(), $entry->updatedAt()));
            }
            foreach ($itemEntries as $entry) {
                $this->entityManager->persist(new ItemAclEntry($entry->item(), $type, $principalId, $entry->level(), $entry->updatedAt()));
            }
            $this->entityManager->flush();

            return GroupInUse::ORPHAN;
        }
        // The principal is no longer a reader: its shares go, and the
        // remaining readers get a new data key.
        $this->resealItems(array_values($items), $actor);

        return null;
    }

    /**
     * The user's personal items with their decrypted current secrets, for
     * the personal export (ADR 0044). Not audited per item: the caller
     * records one vault.exported event. Folder paths are relative to the
     * personal root ("" for the root itself).
     *
     * @return list<array{folder: string, item: Item, secrets: SecretFields}>
     */
    public function personalItemsForExport(TenantUser $user): array
    {
        $this->assertSameTenant($user);
        $result = [];
        $pending = [[$this->personalRoot($user), '']];
        while ([] !== $pending) {
            [$folder, $path] = array_shift($pending);
            foreach ($this->itemsIn($folder) as $item) {
                $version = $this->version($item, $item->currentVersion());
                $dataKey = $this->tryDataKey($item, $version->dataKeyVersion(), $user);
                if (null === $dataKey) {
                    continue;
                }
                $result[] = ['folder' => $path, 'item' => $item, 'secrets' => new SecretFields($this->decryptFields($item, $version, $dataKey))];
            }
            foreach ($this->subfolders($folder) as $child) {
                $pending[] = [$child, '' === $path ? $child->name() : $path.'/'.$child->name()];
            }
        }

        return $result;
    }

    /**
     * Removes an item with its versions, fields, shares, rules, marks and
     * attachments; the caller flushes.
     */
    private function purgeItem(Item $item): void
    {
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
        $this->marks->forgetItem($item);
        foreach ($this->entityManager->getRepository(ItemAttachment::class)->findBy(['item' => $item]) as $attachment) {
            $this->removeAttachment($attachment);
        }
        $this->entityManager->remove($item);
    }

    /**
     * @return list<Item>
     */
    private function itemsBelow(Folder $folder): array
    {
        $items = [];
        $pending = [$folder];
        for ($seen = 0; [] !== $pending; ++$seen) {
            if ($seen > 100000) {
                throw new \RuntimeException('Folder tree too large or cyclic.');
            }
            $current = array_shift($pending);
            array_push($items, ...$this->itemsIn($current));
            array_push($pending, ...$this->subfolders($current));
        }

        return $items;
    }

    /**
     * @param list<Item> $items
     */
    private function allHaveReaders(array $items): bool
    {
        foreach ($items as $item) {
            if (!$this->shares->hasReaders($item)) {
                return false;
            }
        }

        return true;
    }

    /**
     * @param list<Item> $items
     */
    private function resealItems(array $items, Actor $actor): void
    {
        foreach ($items as $item) {
            $this->resealItem($item, $actor);
        }
    }

    private function resealItem(Item $item, Actor $actor): ResealOutcome
    {
        $this->entityManager->refresh($item, LockMode::PESSIMISTIC_WRITE);
        $outcome = $this->shares->reseal($item);
        $this->entityManager->flush();
        if (ResealOutcome::KeyReplaced === $outcome) {
            $this->trail->recordTenantEvent('item.key_rotated', $actor, ['data_key_version' => $item->dataKeyVersion()], 'item', $item->id());
        }

        return $outcome;
    }

    /**
     * Levels above the folder (0 for a top-level folder).
     */
    private function depthOf(Folder $folder): int
    {
        $depth = 0;
        for ($current = $this->parentOf($folder); null !== $current && $depth <= self::MAX_DEPTH; $current = $this->parentOf($current)) {
            ++$depth;
        }

        return $depth;
    }

    /**
     * Levels of the subtree below the folder (0 without subfolders).
     */
    private function heightOf(Folder $folder, int $level = 0): int
    {
        if ($level > self::MAX_DEPTH) {
            return $level;
        }
        $height = 0;
        foreach ($this->subfolders($folder) as $child) {
            $height = max($height, 1 + $this->heightOf($child, $level + 1));
        }

        return $height;
    }

    /**
     * @throws NoAccess
     */
    /**
     * @param list<string>|null $managed null: $secrets replace all fields
     *
     * @throws NoAccess
     * @throws RuleViolation
     */
    private function writeSecrets(Item $item, SecretFields $secrets, TenantUser $author, ?array $managed, ?int $expectedVersion, ?int $restoredFrom = null, bool $policyConfirmed = false): ?ItemVersion
    {
        $this->requirePermission($item, $author, Permission::Write, null === $restoredFrom ? 'save' : 'restore');
        $violation = null;
        $outcome = $this->entityManager->wrapInTransaction(function () use ($item, $secrets, $author, $managed, $expectedVersion, $restoredFrom, $policyConfirmed, &$violation): ItemVersion|string {
            // Checked again under the item lock: access taken away while the
            // request was on its way no longer allows the save (ASVS 15.4.2).
            if (!$this->stillAllowed($item, $author, Permission::Write)) {
                return 'denied';
            }
            if (null !== $expectedVersion && $item->currentVersion() !== $expectedVersion) {
                return 'changed';
            }
            $dataKey = $this->tryDataKey($item, $item->dataKeyVersion(), $author);
            if (null === $dataKey) {
                return 'denied';
            }
            if (null !== $managed) {
                $current = $this->version($item, $item->currentVersion());
                $currentKey = $current->dataKeyVersion() === $item->dataKeyVersion() ? $dataKey : $this->tryDataKey($item, $current->dataKeyVersion(), $author);
                if (null === $currentKey) {
                    return 'denied';
                }
                $old = $this->decryptFields($item, $current, $currentKey);
                $merged = array_diff_key($old, array_flip($managed)) + $secrets->all();
                ksort($merged, \SORT_STRING);
                if ($merged === $old) {
                    return 'unchanged';
                }
                // Only a new or changed password meets the policy: older
                // passwords do not block editing the rest (ADR 0039).
                $password = $merged[self::POLICY_FIELD] ?? '';
                if ($password !== ($old[self::POLICY_FIELD] ?? '')) {
                    try {
                        $this->policies->check($item->folder(), $password, $policyConfirmed);
                    } catch (PolicyViolation $e) {
                        // Thrown outside: an exception here would close the entity manager.
                        $violation = $e;

                        return 'policy';
                    }
                }
                $secrets = new SecretFields($merged);
            }
            $version = $this->writeVersion($item, $dataKey, $secrets, $author);
            $item->recommendRotation(false);
            $this->entityManager->flush();
            $this->trail->recordTenantEvent(
                null === $restoredFrom ? 'item.secrets_saved' : 'item.version_restored',
                $this->actor($author),
                self::auditedFields($item, $secrets, ['version' => $version->version()]) + (null === $restoredFrom ? [] : ['restored_from' => $restoredFrom]),
                'item',
                $item->id(),
            );

            return $version;
        });

        return match ($outcome) {
            'denied' => $this->denied($item, $author, 'save'),
            'changed' => throw new RuleViolation(RuleViolation::CHANGED, 'The item was changed in the meantime.'),
            'policy' => throw $violation ?? new \LogicException('Policy violation without details.'),
            'unchanged' => null,
            default => $outcome,
        };
    }

    /**
     * @return array<string, string> field name => value, sorted by name
     */
    private function decryptFields(Item $item, ItemVersion $itemVersion, SymmetricKey $dataKey): array
    {
        $values = [];
        foreach ($this->entityManager->getRepository(ItemField::class)->findBy(['version' => $itemVersion]) as $field) {
            try {
                $values[$field->name()] = ItemCrypto::decryptField($dataKey, $item, $itemVersion->version(), $itemVersion->dataKeyVersion(), $field->name(), $field->ciphertext());
            } catch (DecryptionFailed $e) {
                throw new \RuntimeException(\sprintf('A secret of item %s is damaged.', $item->id()), 0, $e);
            }
        }
        ksort($values, \SORT_STRING);

        return $values;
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
     * Locks the item row and decides again with the access rules as they
     * are now (an access change commits before or after, never between).
     */
    private function stillAllowed(Item $item, TenantUser $user, Permission $needed): bool
    {
        $this->entityManager->refresh($item, LockMode::PESSIMISTIC_WRITE);

        return $this->allows($user, $this->paths->forItemAsStored($item), $needed);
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
            ?? throw new RuleViolation(RuleViolation::NO_VERSION, 'No such version.');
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
     * @throws RuleViolation for an object of another tenant
     */
    private function assertSameTenant(TenantUser|Group|Folder|Item|null $object): void
    {
        if (null !== $object && !$object->tenantId()->equals($this->context->current())) {
            throw new RuleViolation(RuleViolation::OTHER_TENANT, 'Object of another tenant.');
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
