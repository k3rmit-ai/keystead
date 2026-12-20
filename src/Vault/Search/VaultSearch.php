<?php

declare(strict_types=1);

namespace Keystead\Vault\Search;

use Doctrine\ORM\EntityManagerInterface;
use Doctrine\ORM\QueryBuilder;
use Keystead\Access\Permission;
use Keystead\Identity\Account\TenantUser;
use Keystead\Vault\Acl\EffectivePermissions;
use Keystead\Vault\Acl\PermissionMap;
use Keystead\Vault\Domain\Item;

/**
 * Searches the plaintext metadata of items (title, user name, URL, tags;
 * ADR 0010) that the user may read (ADR 0021).
 *
 * The tenant filter and the access filter are both part of the query:
 * items in folders the user may read, except items whose own ACL entries
 * decide for the user, plus those of them that allow reading. Secrets are
 * never searched; they are encrypted.
 *
 * Every word of the query must occur in one of the fields
 * (case-insensitive substring); LIKE wildcards in the query match
 * literally.
 */
final readonly class VaultSearch
{
    public const int MIN_LENGTH = 2;
    public const int MAX_LENGTH = 100;
    public const int MAX_WORDS = 5;
    public const int LIMIT = 50;

    public function __construct(
        private EntityManagerInterface $entityManager,
        private EffectivePermissions $permissions,
        /** Above this many ids the access filter runs on the result pages instead (database parameter limits). */
        private int $maxIdsInQuery = 5000,
    ) {
    }

    /**
     * @return list<string> the words that will be searched for (empty: query too short)
     */
    public static function words(string $query): array
    {
        $query = mb_substr(trim($query), 0, self::MAX_LENGTH);
        if (mb_strlen($query) < self::MIN_LENGTH) {
            return [];
        }
        $words = preg_split('/\s+/u', mb_strtolower($query), -1, \PREG_SPLIT_NO_EMPTY);

        return \array_slice(array_values(array_unique(false === $words ? [] : $words)), 0, self::MAX_WORDS);
    }

    public function search(TenantUser $user, string $query): SearchResult
    {
        $words = self::words($query);
        if ([] === $words) {
            return new SearchResult([], false);
        }
        $map = $this->permissions->for($user);
        $readableFolders = $map->readableFolderIds();
        $ownEntries = $map->itemsWithOwnEntries();
        $readableOwn = $map->readableItemsWithOwnEntries();
        if ([] === $readableFolders && [] === $readableOwn) {
            return new SearchResult([], false);
        }

        $qb = $this->entityManager->createQueryBuilder()->select('i')->from(Item::class, 'i');
        foreach ($words as $n => $word) {
            $qb->andWhere(\sprintf("LOWER(i.title) LIKE :w%1\$d ESCAPE '!' OR LOWER(i.username) LIKE :w%1\$d ESCAPE '!' OR LOWER(i.url) LIKE :w%1\$d ESCAPE '!' OR LOWER(i.tags) LIKE :w%1\$d ESCAPE '!'", $n))
                ->setParameter('w'.$n, '%'.strtr($word, ['!' => '!!', '%' => '!%', '_' => '!_']).'%');
        }
        $qb->orderBy('i.title', 'ASC')->addOrderBy('i.id', 'ASC');

        $inQuery = \count($readableFolders) + \count($ownEntries) <= $this->maxIdsInQuery;
        if ($inQuery) {
            $this->restrict($qb, $readableFolders, $ownEntries, $readableOwn);

            return $this->collect($qb, $map, self::LIMIT + 1);
        }

        // Very large trees: page through the matches and filter each page.
        return $this->collect($qb, $map, self::LIMIT + 1, 500);
    }

    /**
     * @param list<string> $readableFolders
     * @param list<string> $ownEntries
     * @param list<string> $readableOwn
     */
    private function restrict(QueryBuilder $qb, array $readableFolders, array $ownEntries, array $readableOwn): void
    {
        $allowed = [];
        if ([] !== $readableFolders) {
            $allowed[] = [] === $ownEntries
                ? 'IDENTITY(i.folder) IN (:folders)'
                : '(IDENTITY(i.folder) IN (:folders) AND i.id NOT IN (:own))';
            $qb->setParameter('folders', $readableFolders);
            if ([] !== $ownEntries) {
                $qb->setParameter('own', $ownEntries);
            }
        }
        if ([] !== $readableOwn) {
            $allowed[] = 'i.id IN (:readable_own)';
            $qb->setParameter('readable_own', $readableOwn);
        }
        $qb->andWhere(implode(' OR ', $allowed));
    }

    /**
     * Runs the query (in pages when $page is set) and keeps what the map
     * allows: a second check of the same decision.
     */
    private function collect(QueryBuilder $qb, PermissionMap $map, int $wanted, ?int $page = null): SearchResult
    {
        $hits = [];
        for ($offset = 0;; $offset += $page) {
            $query = $qb->getQuery()->setFirstResult($offset)->setMaxResults($page ?? $wanted);
            $rows = $query->getResult();
            \assert(\is_array($rows));
            foreach ($rows as $item) {
                \assert($item instanceof Item);
                $permission = $map->item($item->id(), $item->folder()->id());
                if ($permission->atLeast(Permission::Read)) {
                    $hits[] = ['item' => $item, 'permission' => $permission];
                }
            }
            if (null === $page || \count($hits) >= $wanted || \count($rows) < $page) {
                break;
            }
        }
        $truncated = \count($hits) > self::LIMIT;

        return new SearchResult(\array_slice($hits, 0, self::LIMIT), $truncated);
    }
}
