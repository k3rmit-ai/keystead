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

    /** Fallback for very large trees: rows per page and at most this many rows scanned. */
    private const int PAGE = 500;
    private const int MAX_SCANNED = 20000;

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

        // Ids only: hydrate just the hits that are shown.
        $qb = $this->entityManager->createQueryBuilder()->select('i.id AS id', 'IDENTITY(i.folder) AS folder')->from(Item::class, 'i');
        foreach ($words as $n => $word) {
            $fields = ["LOWER(i.title) LIKE :w{$n} ESCAPE '!'", "LOWER(i.username) LIKE :w{$n} ESCAPE '!'", "LOWER(i.url) LIKE :w{$n} ESCAPE '!'"];
            $qb->setParameter('w'.$n, self::pattern($word));
            $tag = self::tagForm($word);
            if ('' !== $tag) {
                $fields[] = "LOWER(i.tags) LIKE :t{$n} ESCAPE '!'";
                $qb->setParameter('t'.$n, self::pattern($tag));
            }
            $qb->andWhere(implode(' OR ', $fields));
        }
        $qb->orderBy('i.title', 'ASC')->addOrderBy('i.id', 'ASC');

        if (\count($readableFolders) + \count($ownEntries) <= $this->maxIdsInQuery) {
            $this->restrict($qb, $readableFolders, $ownEntries, $readableOwn);
            $rows = self::rows($qb->getQuery()->setMaxResults(self::LIMIT + 1)->getScalarResult());
            [$ids, $truncated] = $this->allowed($rows, $map);
        } else {
            // Very large trees: page through the matches and filter each
            // page, scanning at most MAX_SCANNED rows.
            $ids = [];
            $truncated = false;
            for ($offset = 0; $offset < self::MAX_SCANNED; $offset += self::PAGE) {
                $rows = self::rows($qb->getQuery()->setFirstResult($offset)->setMaxResults(self::PAGE)->getScalarResult());
                [$page, $more] = $this->allowed($rows, $map, self::LIMIT - \count($ids));
                $ids = [...$ids, ...$page];
                if ($more || \count($rows) < self::PAGE) {
                    $truncated = $more;
                    break;
                }
                $truncated = $offset + self::PAGE >= self::MAX_SCANNED;
            }
        }

        $items = [];
        foreach ($this->entityManager->getRepository(Item::class)->findBy(['id' => $ids]) as $item) {
            $items[$item->id()] = $item;
        }
        $hits = [];
        foreach ($ids as $id) {
            if (isset($items[$id])) {
                $hits[] = ['item' => $items[$id], 'permission' => $map->item($id, $items[$id]->folder()->id())];
            }
        }

        return new SearchResult($hits, $truncated);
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
     * The ids the map allows (a second check of the same decision), at most
     * $limit, and whether there were more.
     *
     * @param list<array{id: string, folder: string}> $rows
     *
     * @return array{list<string>, bool}
     */
    private function allowed(array $rows, PermissionMap $map, int $limit = self::LIMIT): array
    {
        $ids = [];
        foreach ($rows as $row) {
            if ($map->item($row['id'], $row['folder'])->atLeast(Permission::Read)) {
                if (\count($ids) >= $limit) {
                    return [$ids, true];
                }
                $ids[] = $row['id'];
            }
        }

        return [$ids, false];
    }

    /**
     * @return list<array{id: string, folder: string}>
     */
    private static function rows(mixed $result): array
    {
        \assert(\is_array($result));
        $rows = [];
        foreach ($result as $row) {
            \assert(\is_array($row) && \is_string($row['id'] ?? null) && \is_string($row['folder'] ?? null));
            $rows[] = ['id' => $row['id'], 'folder' => $row['folder']];
        }

        return $rows;
    }

    private static function pattern(string $word): string
    {
        return '%'.strtr($word, ['!' => '!!', '%' => '!%', '_' => '!_']).'%';
    }

    /**
     * The word as it appears inside the stored JSON list of tags (slashes
     * and backslashes escaped); JSON syntax characters are dropped so that
     * they cannot match the list structure.
     */
    private static function tagForm(string $word): string
    {
        $plain = str_replace(['"', '[', ']', ','], '', $word);

        return '' === $plain ? '' : substr(json_encode($plain, \JSON_UNESCAPED_UNICODE | \JSON_THROW_ON_ERROR), 1, -1);
    }
}
