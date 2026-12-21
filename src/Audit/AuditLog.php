<?php

declare(strict_types=1);

namespace Keystead\Audit;

use Doctrine\DBAL\Connection;
use Doctrine\DBAL\Query\QueryBuilder;

/**
 * Reads audit events for display, newest first, page by page (keyset
 * pagination on the sequence number, so later events never shift pages).
 *
 * Platform events and the events of one tenant are separate chains; the
 * tenant query always filters on tenant_id (raw DBAL, the tenant filter
 * does not apply here).
 */
final readonly class AuditLog
{
    public const int PAGE_SIZE = 50;

    public function __construct(private Connection $connection)
    {
    }

    public function platform(AuditFilter $filter, ?int $before = null, int $limit = self::PAGE_SIZE): AuditPage
    {
        return $this->page($this->connection->createQueryBuilder()->from('platform_audit_events'), $filter, $before, $limit);
    }

    public function tenant(string $tenantId, AuditFilter $filter, ?int $before = null, int $limit = self::PAGE_SIZE): AuditPage
    {
        $query = $this->connection->createQueryBuilder()
            ->from('audit_events')
            ->where('tenant_id = :tenant')
            ->setParameter('tenant', $tenantId);

        return $this->page($query, $filter, $before, $limit);
    }

    /**
     * Distinct actions of the platform chain, for the filter's suggestions.
     *
     * @return list<string>
     */
    public function platformActions(): array
    {
        return $this->actions($this->connection->createQueryBuilder()->from('platform_audit_events'));
    }

    /**
     * @return list<string>
     */
    public function tenantActions(string $tenantId): array
    {
        return $this->actions($this->connection->createQueryBuilder()->from('audit_events')->where('tenant_id = :tenant')->setParameter('tenant', $tenantId));
    }

    private function page(QueryBuilder $query, AuditFilter $filter, ?int $before, int $limit): AuditPage
    {
        $limit = max(1, min($limit, 1000));
        $query->select('sequence', 'occurred_at', 'actor_type', 'actor_label', 'action', 'subject_type', 'subject_id', 'ip', 'context')
            ->orderBy('sequence', 'DESC')
            ->setMaxResults($limit + 1);
        if (null !== $before) {
            $query->andWhere('sequence < :before')->setParameter('before', $before);
        }
        if (null !== $filter->action) {
            if (str_ends_with($filter->action, '.')) {
                $query->andWhere("action LIKE :action ESCAPE '!'")->setParameter('action', self::escapeLike($filter->action).'%');
            } else {
                $query->andWhere('action = :action')->setParameter('action', $filter->action);
            }
        }
        if (null !== $filter->actor) {
            $query->andWhere("LOWER(actor_label) LIKE :actor ESCAPE '!'")->setParameter('actor', '%'.self::escapeLike(mb_strtolower($filter->actor)).'%');
        }
        if (null !== $filter->from) {
            $query->andWhere('occurred_at >= :from')->setParameter('from', $filter->from->setTimezone(new \DateTimeZone('UTC'))->format('Y-m-d H:i:s'));
        }
        if (null !== $filter->until) {
            $query->andWhere('occurred_at < :until')->setParameter('until', $filter->until->setTimezone(new \DateTimeZone('UTC'))->format('Y-m-d H:i:s'));
        }

        $entries = [];
        foreach ($query->fetchAllAssociative() as $row) {
            $entries[] = AuditEntry::fromRow($row);
        }
        $next = null;
        if (\count($entries) > $limit) {
            array_pop($entries);
            $next = array_last($entries)->sequence;
        }

        return new AuditPage($entries, $next);
    }

    /**
     * @return list<string>
     */
    private function actions(QueryBuilder $query): array
    {
        $actions = $query->select('DISTINCT action')->orderBy('action')->setMaxResults(500)->fetchFirstColumn();

        return array_values(array_filter($actions, \is_string(...)));
    }

    private static function escapeLike(string $value): string
    {
        // "!" as escape character: independent of the database's backslash handling.
        return strtr($value, ['!' => '!!', '%' => '!%', '_' => '!_']);
    }
}
