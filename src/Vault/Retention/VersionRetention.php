<?php

declare(strict_types=1);

namespace Keystead\Vault\Retention;

use Doctrine\DBAL\ArrayParameterType;
use Doctrine\DBAL\Connection;
use Doctrine\DBAL\LockMode;
use Doctrine\ORM\EntityManagerInterface;
use Keystead\Audit\Actor;
use Keystead\Audit\AuditTrail;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tenancy\Domain\TenantId;
use Psr\Clock\ClockInterface;

/**
 * Deletes older item versions by the tenant's rule (ASVS V14.2.4): keep
 * the newest N older versions and/or older versions younger than X days.
 * The current version of an item is never deleted. Without a rule nothing
 * is deleted (the default, as before 0.9).
 */
final readonly class VersionRetention
{
    public function __construct(
        private Connection $connection,
        private EntityManagerInterface $entityManager,
        private TenantContext $context,
        private AuditTrail $trail,
        private ClockInterface $clock,
    ) {
    }

    /**
     * @return bool false when nothing changed
     */
    public function changeSettings(Tenant $tenant, ?int $count, ?int $days, Actor $actor): bool
    {
        $tenantId = $tenant->id();

        return $this->context->runAs($tenantId, fn (): bool => $this->entityManager->wrapInTransaction(function () use ($tenantId, $count, $days, $actor): bool {
            $tenant = $this->entityManager->find(Tenant::class, $tenantId->value);
            if (!$tenant instanceof Tenant) {
                return false;
            }
            $this->entityManager->refresh($tenant, LockMode::PESSIMISTIC_WRITE);
            if ($tenant->versionKeepCount() === $count && $tenant->versionKeepDays() === $days) {
                return false;
            }
            $tenant->changeVersionRetention($count, $days);
            $this->entityManager->flush();
            $this->trail->recordTenantEvent('tenant.retention_changed', $actor, ['keep_versions' => $count, 'keep_days' => $days], 'tenant', $tenantId->value);

            return true;
        }));
    }

    /**
     * Whether users may export their personal items unencrypted (ADR 0044).
     *
     * @return bool false when nothing changed
     */
    public function changePlaintextExport(Tenant $tenant, bool $allowed, Actor $actor): bool
    {
        $tenantId = $tenant->id();

        return $this->context->runAs($tenantId, fn (): bool => $this->entityManager->wrapInTransaction(function () use ($tenantId, $allowed, $actor): bool {
            $tenant = $this->entityManager->find(Tenant::class, $tenantId->value);
            if (!$tenant instanceof Tenant) {
                return false;
            }
            $this->entityManager->refresh($tenant, LockMode::PESSIMISTIC_WRITE);
            if ($tenant->plaintextExport() === $allowed) {
                return false;
            }
            $tenant->changePlaintextExport($allowed);
            $this->entityManager->flush();
            $this->trail->recordTenantEvent('tenant.plaintext_export_changed', $actor, ['allowed' => $allowed], 'tenant', $tenantId->value);

            return true;
        }));
    }

    /**
     * Whether attachments are accepted unscanned while the malware scanner
     * is unreachable (ADR 0046).
     *
     * @return bool false when nothing changed
     */
    public function changeAcceptUnscanned(Tenant $tenant, bool $accept, Actor $actor): bool
    {
        $tenantId = $tenant->id();

        return $this->context->runAs($tenantId, fn (): bool => $this->entityManager->wrapInTransaction(function () use ($tenantId, $accept, $actor): bool {
            $tenant = $this->entityManager->find(Tenant::class, $tenantId->value);
            if (!$tenant instanceof Tenant) {
                return false;
            }
            $this->entityManager->refresh($tenant, LockMode::PESSIMISTIC_WRITE);
            if ($tenant->acceptUnscanned() === $accept) {
                return false;
            }
            $tenant->changeAcceptUnscanned($accept);
            $this->entityManager->flush();
            $this->trail->recordTenantEvent('tenant.malware_scan_changed', $actor, ['accept_unscanned' => $accept], 'tenant', $tenantId->value);

            return true;
        }));
    }

    /**
     * Applies the tenant's rule; returns the number of deleted versions.
     */
    public function prune(TenantId $tenantId): int
    {
        $rule = $this->connection->fetchAssociative('SELECT version_keep_count, version_keep_days FROM tenants WHERE id = ?', [$tenantId->value]);
        $count = is_numeric($rule['version_keep_count'] ?? null) ? (int) $rule['version_keep_count'] : null;
        $days = is_numeric($rule['version_keep_days'] ?? null) ? (int) $rule['version_keep_days'] : null;
        if (null === $count && null === $days) {
            return 0;
        }
        $cutoff = null === $days ? null : $this->clock->now()->setTimezone(new \DateTimeZone('UTC'))->modify(\sprintf('-%d days', $days))->format('Y-m-d H:i:s');
        $items = $this->connection->fetchAllAssociative(
            'SELECT i.id, i.current_version FROM items i WHERE i.tenant_id = ? AND (SELECT COUNT(*) FROM item_versions v WHERE v.item_id = i.id) > 1',
            [$tenantId->value],
        );
        $deleted = 0;
        foreach ($items as $item) {
            $itemId = $item['id'] ?? null;
            if (!\is_string($itemId)) {
                continue;
            }
            $current = is_numeric($item['current_version'] ?? null) ? (int) $item['current_version'] : -1;
            $versions = $this->connection->fetchAllAssociative('SELECT id, version, created_at FROM item_versions WHERE item_id = ? ORDER BY version DESC', [$itemId]);
            $older = 0;
            $doomed = [];
            foreach ($versions as $version) {
                if ((int) (is_numeric($version['version'] ?? null) ? $version['version'] : 0) === $current) {
                    continue;
                }
                ++$older;
                $tooMany = null !== $count && $older > $count;
                $tooOld = null !== $cutoff && \is_string($version['created_at'] ?? null) && substr($version['created_at'], 0, 19) < $cutoff;
                if (($tooMany || $tooOld) && \is_string($version['id'] ?? null)) {
                    $doomed[] = $version['id'];
                }
            }
            if ([] === $doomed) {
                continue;
            }
            $this->connection->transactional(function () use ($doomed): void {
                $this->connection->executeStatement('DELETE FROM item_fields WHERE version_id IN (?)', [$doomed], [ArrayParameterType::STRING]);
                $this->connection->executeStatement('DELETE FROM item_versions WHERE id IN (?)', [$doomed], [ArrayParameterType::STRING]);
            });
            $deleted += \count($doomed);
        }
        if ($deleted > 0) {
            $this->context->runAs($tenantId, fn () => $this->trail->recordTenantEvent('vault.versions_pruned', Actor::system('retention'), ['versions' => $deleted, 'keep_versions' => $count, 'keep_days' => $days]));
        }

        return $deleted;
    }
}
