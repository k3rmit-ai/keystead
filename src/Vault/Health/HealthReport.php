<?php

declare(strict_types=1);

namespace Keystead\Vault\Health;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Access\Permission;
use Keystead\Identity\Account\TenantUser;
use Keystead\Vault\Acl\EffectivePermissions;
use Keystead\Vault\Domain\Folder;
use Keystead\Vault\Domain\Item;
use Keystead\Vault\Domain\ItemHealth;
use Keystead\Vault\Policy\PasswordPolicies;
use Psr\Clock\ClockInterface;

/**
 * The password health overview (ADR 0040) from the analysed values: weak,
 * reused, old (older than the policy's maximum age), breached, and items
 * whose password should change because someone lost access. For a user:
 * the items they may read, reuse counted among those only. For the
 * tenant: counts, and items only where administrators may see them.
 */
final readonly class HealthReport
{
    public const array CATEGORIES = ['weak', 'reused', 'old', 'breached', 'rotation'];
    /** Rows read at most per report. */
    public const int MAX_ROWS = 10000;
    /** Items listed per category. */
    public const int LISTED = 100;

    public function __construct(
        private EntityManagerInterface $entityManager,
        private EffectivePermissions $permissions,
        private PasswordPolicies $policies,
        private ClockInterface $clock,
    ) {
    }

    /**
     * @return array{counts: array<string, int>, items: array<string, list<Item>>, analysed: int, pending: int, truncated: bool}
     */
    public function forUser(TenantUser $user): array
    {
        $map = $this->permissions->for($user);
        $folders = $map->readableFolderIds();
        $own = $map->readableItemsWithOwnEntries();
        if ([] === $folders && [] === $own) {
            return $this->summarise([], [], 0, false);
        }
        $qb = $this->entityManager->createQueryBuilder()->select('i')->from(Item::class, 'i');
        $or = [];
        if ([] !== $folders) {
            $or[] = 'IDENTITY(i.folder) IN (:folders)';
            $qb->setParameter('folders', $folders);
        }
        if ([] !== $own) {
            $or[] = 'i.id IN (:own)';
            $qb->setParameter('own', $own);
        }
        /** @var list<Item> $candidates */
        $candidates = $qb->where(implode(' OR ', $or))->orderBy('i.title', 'ASC')->setMaxResults(self::MAX_ROWS + 1)->getQuery()->getResult();
        $truncated = \count($candidates) > self::MAX_ROWS;
        $items = [];
        foreach (\array_slice($candidates, 0, self::MAX_ROWS) as $item) {
            if ($map->item($item->id(), $item->folder()->id())->atLeast(Permission::Read)) {
                $items[$item->id()] = $item;
            }
        }

        return $this->summarise($items, $this->healthOf(array_keys($items)), \count($items), $truncated);
    }

    /**
     * @param bool $listItems false: counts only (administrator visibility "deny")
     *
     * @return array{counts: array<string, int>, items: array<string, list<Item>>, analysed: int, pending: int, truncated: bool}
     */
    public function forTenant(bool $listItems): array
    {
        /** @var list<Item> $all */
        $all = $this->entityManager->createQueryBuilder()->select('i')->from(Item::class, 'i')
            ->orderBy('i.title', 'ASC')->setMaxResults(self::MAX_ROWS + 1)->getQuery()->getResult();
        $truncated = \count($all) > self::MAX_ROWS;
        $items = [];
        foreach (\array_slice($all, 0, self::MAX_ROWS) as $item) {
            $items[$item->id()] = $item;
        }
        $report = $this->summarise($items, $this->healthOf(array_keys($items)), \count($items), $truncated);
        if (!$listItems) {
            $report['items'] = array_fill_keys(self::CATEGORIES, []);
        }

        return $report;
    }

    /**
     * @param list<string> $ids
     *
     * @return array<string, ItemHealth>
     */
    private function healthOf(array $ids): array
    {
        $health = [];
        foreach (array_chunk($ids, 1000) as $chunk) {
            /** @var list<ItemHealth> $rows */
            $rows = $this->entityManager->createQueryBuilder()->select('h')->from(ItemHealth::class, 'h')
                ->where('IDENTITY(h.item) IN (:ids)')->setParameter('ids', $chunk)->getQuery()->getResult();
            foreach ($rows as $row) {
                $health[$row->item()->id()] = $row;
            }
        }

        return $health;
    }

    /**
     * @param array<string, Item>       $items
     * @param array<string, ItemHealth> $health
     *
     * @return array{counts: array<string, int>, items: array<string, list<Item>>, analysed: int, pending: int, truncated: bool}
     */
    private function summarise(array $items, array $health, int $total, bool $truncated): array
    {
        $found = array_fill_keys(self::CATEGORIES, []);
        $fingerprints = [];
        $pending = 0;
        foreach ($items as $id => $item) {
            $row = $health[$id] ?? null;
            if (null === $row || $row->analysedVersion() !== $item->currentVersion()) {
                ++$pending;
            }
            if (null !== $row && $row->hasPassword() && null !== $row->fingerprint()) {
                $fingerprints[$row->fingerprint()][] = $id;
            }
        }
        $now = $this->clock->now();
        $maxAge = [];
        foreach ($items as $id => $item) {
            $row = $health[$id] ?? null;
            if ($item->rotationRecommended()) {
                $found['rotation'][] = $item;
            }
            if (null === $row || !$row->hasPassword()) {
                continue;
            }
            if ($row->strength() <= PasswordStrength::WEAK) {
                $found['weak'][] = $item;
            }
            if (\count($fingerprints[$row->fingerprint()] ?? []) > 1) {
                $found['reused'][] = $item;
            }
            if (true === $row->breached()) {
                $found['breached'][] = $item;
            }
            $folder = $item->folder();
            $days = $maxAge[$folder->id()] ??= $this->maxAgeDays($folder);
            $since = $row->passwordSince();
            if (null !== $days && null !== $since && $since < $now->modify(\sprintf('-%d days', $days))) {
                $found['old'][] = $item;
            }
        }
        $counts = [];
        $listed = [];
        foreach ($found as $category => $list) {
            $counts[$category] = \count($list);
            $listed[$category] = \array_slice($list, 0, self::LISTED);
        }

        return ['counts' => $counts, 'items' => $listed, 'analysed' => $total - $pending, 'pending' => $pending, 'truncated' => $truncated];
    }

    private function maxAgeDays(Folder $folder): ?int
    {
        return $this->policies->effective($folder)?->maxAgeDays;
    }
}
