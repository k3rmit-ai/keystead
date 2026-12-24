<?php

declare(strict_types=1);

namespace Keystead\Backup;

use Doctrine\DBAL\ArrayParameterType;
use Doctrine\DBAL\Connection;
use Keystead\Tenancy\Domain\TenantId;

/**
 * The newest backup outcome per tenant, read from the platform audit chain
 * (tenant.backup_created / tenant.backup_failed), for the administration.
 */
final readonly class BackupStatus
{
    public const string CREATED = 'tenant.backup_created';
    public const string FAILED = 'tenant.backup_failed';

    public function __construct(private Connection $connection)
    {
    }

    /**
     * @return array{ok: bool, at: string, bytes: int|null, reason: string|null}|null null if the tenant was never backed up
     */
    public function latest(TenantId $tenant): ?array
    {
        $row = $this->connection->createQueryBuilder()
            ->select('action', 'occurred_at', 'context')
            ->from('platform_audit_events')
            ->where('subject_type = :type')->andWhere('subject_id = :id')->andWhere('action IN (:actions)')
            ->setParameter('type', 'tenant')
            ->setParameter('id', $tenant->value)
            ->setParameter('actions', [self::CREATED, self::FAILED], ArrayParameterType::STRING)
            ->orderBy('sequence', 'DESC')
            ->setMaxResults(1)
            ->fetchAssociative();
        if (false === $row) {
            return null;
        }
        $context = \is_string($row['context'] ?? null) ? json_decode($row['context'], true) : null;
        $context = \is_array($context) ? $context : [];

        return [
            'ok' => self::CREATED === ($row['action'] ?? null),
            'at' => \is_string($row['occurred_at'] ?? null) ? substr($row['occurred_at'], 0, 16) : '',
            'bytes' => \is_int($context['bytes'] ?? null) ? $context['bytes'] : null,
            'reason' => \is_string($context['reason'] ?? null) ? $context['reason'] : null,
        ];
    }
}
