<?php

declare(strict_types=1);

namespace Keystead\Vault\Acl;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Access\AccessControlService;
use Keystead\Access\AclEntry;
use Keystead\Access\AclPath;
use Keystead\Access\Permission;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Principal\PrincipalType;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Vault\Domain\Folder;
use Keystead\Vault\Domain\FolderAclEntry;
use Keystead\Vault\Domain\ItemAclEntry;
use Psr\Log\LoggerInterface;

/**
 * What one user may do with every folder of the tenant, and with every
 * item that has its own ACL entries for the user, computed set-based for
 * browsing and search (ADR 0021).
 *
 * Three queries load the folder tree and the ACL entries of the user and
 * the user's groups; entries of other principals never change the user's
 * result (AclResolver only looks at matching entries), so they are left
 * out. The decision itself is still AccessControlService's: every folder
 * and item gets the same AclPath AclPaths would build, only from memory.
 */
final readonly class EffectivePermissions
{
    private const int MAX_DEPTH = 256;

    public function __construct(
        private EntityManagerInterface $entityManager,
        private AccessControlService $access,
        private TenantContext $context,
        private LoggerInterface $logger,
    ) {
    }

    public function for(TenantUser $user): PermissionMap
    {
        $principals = $this->access->principalsOf($user);
        /** @var array<string, array{parent: ?string, owner: ?string}> $folders */
        $folders = [];
        foreach (self::rows($this->entityManager->createQuery(\sprintf('SELECT f.id, f.parentId, IDENTITY(f.owner) AS owner FROM %s f', Folder::class))->getArrayResult()) as $row) {
            $folders[self::string($row, 'id')] = ['parent' => self::nullableString($row['parentId'] ?? null), 'owner' => self::nullableString($row['owner'] ?? null)];
        }

        $folderEntries = [];
        $itemEntries = [];
        $itemFolders = [];
        if ([] !== $principals) {
            [$where, $parameters] = self::principalCondition($principals);
            $query = $this->entityManager->createQuery(\sprintf('SELECT IDENTITY(e.folder) AS target, e.principalType, e.principalId, e.level FROM %s e WHERE %s', FolderAclEntry::class, $where));
            foreach (self::rows($query->setParameters($parameters)->getResult()) as $row) {
                $folderEntries[self::string($row, 'target')][] = self::entry($row);
            }
            $query = $this->entityManager->createQuery(\sprintf('SELECT IDENTITY(e.item) AS target, IDENTITY(i.folder) AS folder, e.principalType, e.principalId, e.level FROM %s e JOIN e.item i WHERE %s', ItemAclEntry::class, $where));
            foreach (self::rows($query->setParameters($parameters)->getResult()) as $row) {
                $itemEntries[self::string($row, 'target')][] = self::entry($row);
                $itemFolders[self::string($row, 'target')] = self::string($row, 'folder');
            }
        }

        $tenant = $this->context->current();
        $folderPaths = [];
        foreach (array_keys($folders) as $id) {
            $levels = [];
            $owner = null;
            for ($current = $id, $depth = 0; null !== $current && isset($folders[$current]); $current = $folders[$current]['parent'], ++$depth) {
                if ($depth > self::MAX_DEPTH) {
                    // Damaged tree (cycle): this folder gets no access,
                    // the rest of the tenant keeps working.
                    $this->logger->error('Folder {folder} is nested too deeply or in a cycle; treated as inaccessible.', ['folder' => $id]);
                    continue 2;
                }
                $owner ??= $folders[$current]['owner'];
                $levels[] = $folderEntries[$current] ?? [];
            }
            $folderPaths[$id] = new AclPath($tenant, $owner, $levels);
        }
        $itemPaths = [];
        foreach ($itemEntries as $itemId => $entries) {
            $folderPath = $folderPaths[$itemFolders[$itemId] ?? ''] ?? null;
            if (null !== $folderPath) {
                $itemPaths[$itemId] = new AclPath($tenant, $folderPath->personalOwnerId, [$entries, ...$folderPath->levels]);
            }
        }

        return new PermissionMap(
            array_map(static fn (array $f): ?string => $f['parent'], $folders),
            $this->access->permissions($user, $folderPaths),
            $this->access->permissions($user, $itemPaths),
            array_intersect_key($itemFolders, $itemPaths),
        );
    }

    /**
     * @param list<array{PrincipalType, string}> $principals
     *
     * @return array{string, array<string, mixed>}
     */
    private static function principalCondition(array $principals): array
    {
        $groups = [];
        $user = null;
        foreach ($principals as [$type, $id]) {
            if (PrincipalType::User === $type) {
                $user = $id;
            } else {
                $groups[] = $id;
            }
        }
        $conditions = ['(e.principalType = :user_type AND e.principalId = :user)'];
        $parameters = ['user_type' => PrincipalType::User, 'user' => $user];
        if ([] !== $groups) {
            $conditions[] = '(e.principalType = :group_type AND e.principalId IN (:groups))';
            $parameters['group_type'] = PrincipalType::Group;
            $parameters['groups'] = $groups;
        }

        return [implode(' OR ', $conditions), $parameters];
    }

    /**
     * @param array<string, mixed> $row
     */
    private static function entry(array $row): AclEntry
    {
        $type = $row['principalType'] ?? null;
        $level = $row['level'] ?? null;
        \assert($type instanceof PrincipalType && $level instanceof Permission);

        return new AclEntry($type, self::string($row, 'principalId'), $level);
    }

    /**
     * @return list<array<string, mixed>>
     */
    private static function rows(mixed $result): array
    {
        \assert(\is_array($result));
        $rows = [];
        foreach ($result as $row) {
            \assert(\is_array($row));
            /** @var array<string, mixed> $row */
            $rows[] = $row;
        }

        return $rows;
    }

    /**
     * @param array<string, mixed> $row
     */
    private static function string(array $row, string $key): string
    {
        $value = $row[$key] ?? null;
        \assert(\is_string($value));

        return $value;
    }

    private static function nullableString(mixed $value): ?string
    {
        \assert(null === $value || \is_string($value));

        return $value;
    }
}
