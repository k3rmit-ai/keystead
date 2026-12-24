<?php

declare(strict_types=1);

namespace Keystead\Metrics;

use Doctrine\DBAL\ArrayParameterType;
use Doctrine\DBAL\Connection;
use Keystead\Backup\BackupStatus;
use Keystead\Shared\Settings\PlatformSettings;
use Psr\Clock\ClockInterface;
use Symfony\Component\DependencyInjection\Attribute\Autowire;

/**
 * Computes the metrics when they are scraped, from the database (ADR 0043):
 * no counters in shared memory, which PHP-FPM workers do not have. Totals
 * only, never per tenant: tenant prefixes can name customers (decision of
 * 2026-12-23). Sign-in and failure figures cover a sliding window and are
 * gauges, not counters.
 */
final readonly class MetricsCollector
{
    /** Same key as Update\Command\UpdateCommand::HEARTBEAT. */
    private const string UPDATE_HEARTBEAT = 'update_requests_heartbeat';

    public function __construct(
        private Connection $connection,
        private PlatformSettings $settings,
        private ClockInterface $clock,
        #[Autowire('%kernel.project_dir%')]
        private string $projectDir,
    ) {
    }

    /**
     * @return list<Metric>
     */
    public function collect(): array
    {
        $now = $this->clock->now()->setTimezone(new \DateTimeZone('UTC'));
        $hourAgo = $now->modify('-1 hour')->format('Y-m-d H:i:s');
        $dayAgo = $now->modify('-1 day')->format('Y-m-d H:i:s');

        return [
            new Metric('keystead_info', 'Installed Keystead version.', [[['version' => $this->version()], 1]]),
            new Metric('keystead_tenants', 'Tenants by status.', $this->grouped('SELECT status AS label, COUNT(*) AS n FROM tenants GROUP BY status', 'status', ['active', 'disabled'])),
            new Metric('keystead_accounts', 'Tenant accounts by status.', $this->grouped('SELECT status AS label, COUNT(*) AS n FROM users GROUP BY status', 'status', ['active', 'disabled'])),
            Metric::single('keystead_platform_admins', 'Platform administrators.', $this->count('SELECT COUNT(*) FROM platform_admins')),
            new Metric('keystead_sign_ins_last_hour', 'Tenant sign-ins in the last hour by result (sliding window).', [
                [['result' => 'success'], $this->auditCount(['login.succeeded'], $hourAgo)],
                [['result' => 'failure'], $this->auditCount(['login.failed'], $hourAgo)],
            ]),
            Metric::single('keystead_account_lockouts_last_hour', 'Accounts locked after failed sign-ins in the last hour.', $this->auditCount(['account.locked'], $hourAgo)),
            Metric::single('keystead_access_denied_last_hour', 'Refused pages of signed-in accounts in the last hour (throttled per account and page).', $this->auditCount(['access.denied'], $hourAgo)),
            Metric::single('keystead_directory_sync_problems_last_day', 'Failed or halted directory synchronisations in the last day.', $this->auditCount(['directory.sync_failed', 'directory.sync_halted'], $dayAgo)),
            new Metric('keystead_queue_messages', 'Messages waiting in the worker queue.', [
                [['queue' => 'default'], $this->count("SELECT COUNT(*) FROM messenger_messages WHERE queue_name = 'default' AND delivered_at IS NULL")],
                [['queue' => 'failed'], $this->count("SELECT COUNT(*) FROM messenger_messages WHERE queue_name = 'failed'")],
            ]),
            Metric::single('keystead_queue_oldest_message_age_seconds', 'Age of the oldest waiting message (0 when the queue is empty); grows when the worker is down.', $this->age($this->connection->fetchOne("SELECT MIN(available_at) FROM messenger_messages WHERE queue_name = 'default' AND delivered_at IS NULL"), $now)),
            Metric::single('keystead_update_timer_heartbeat_age_seconds', 'Seconds since the update request timer last ran (-1 if never, for example in Docker).', $this->age($this->settings->get(self::UPDATE_HEARTBEAT), $now, -1)),
            Metric::single('keystead_update_failures_last_day', 'Failed updates in the last day.', $this->platformCount(['update.failed'], $dayAgo)),
            ...$this->backups($now, $dayAgo),
        ];
    }

    /**
     * @return list<Metric>
     */
    private function backups(\DateTimeImmutable $now, string $dayAgo): array
    {
        $tenants = $this->connection->fetchFirstColumn('SELECT id FROM tenants');
        $latest = [];
        foreach ($this->connection->fetchAllAssociative(
            'SELECT subject_id, MAX(occurred_at) AS last FROM platform_audit_events WHERE action = ? GROUP BY subject_id',
            [BackupStatus::CREATED],
        ) as $row) {
            if (\is_string($row['subject_id'] ?? null)) {
                $latest[$row['subject_id']] = $row['last'] ?? null;
            }
        }
        $oldest = 0;
        $without = 0;
        foreach ($tenants as $tenant) {
            if (!\is_string($tenant) || !isset($latest[$tenant])) {
                ++$without;
                continue;
            }
            $oldest = max($oldest, $this->age($latest[$tenant], $now));
        }

        return [
            Metric::single('keystead_backup_oldest_age_seconds', 'Age of the oldest "newest successful backup" over all tenants that have one.', $oldest),
            Metric::single('keystead_backup_tenants_without_backup', 'Tenants that have no successful backup yet.', $without),
            Metric::single('keystead_backup_failures_last_day', 'Failed tenant backups in the last day.', $this->platformCount([BackupStatus::FAILED], $dayAgo)),
        ];
    }

    /**
     * @param list<string> $expected labels always reported, also with 0
     *
     * @return list<array{array<string, string>, int}>
     */
    private function grouped(string $sql, string $label, array $expected): array
    {
        $values = array_fill_keys($expected, 0);
        foreach ($this->connection->fetchAllAssociative($sql) as $row) {
            if (\is_string($row['label'] ?? null)) {
                $values[$row['label']] = (int) (is_numeric($row['n'] ?? null) ? $row['n'] : 0);
            }
        }
        ksort($values);
        $samples = [];
        foreach ($values as $value => $count) {
            $samples[] = [[$label => $value], $count];
        }

        return $samples;
    }

    /**
     * @param list<string> $actions
     */
    private function auditCount(array $actions, string $since): int
    {
        return $this->count('SELECT COUNT(*) FROM audit_events WHERE action IN (?) AND occurred_at >= ?', [$actions, $since], [ArrayParameterType::STRING, \Doctrine\DBAL\ParameterType::STRING]);
    }

    /**
     * @param list<string> $actions
     */
    private function platformCount(array $actions, string $since): int
    {
        return $this->count('SELECT COUNT(*) FROM platform_audit_events WHERE action IN (?) AND occurred_at >= ?', [$actions, $since], [ArrayParameterType::STRING, \Doctrine\DBAL\ParameterType::STRING]);
    }

    /**
     * @param list<mixed>                                           $params
     * @param list<ArrayParameterType|\Doctrine\DBAL\ParameterType> $types
     */
    private function count(string $sql, array $params = [], array $types = []): int
    {
        $value = $this->connection->fetchOne($sql, $params, $types);

        return is_numeric($value) ? (int) $value : 0;
    }

    private function age(mixed $timestamp, \DateTimeImmutable $now, int $none = 0): int
    {
        if (!\is_string($timestamp) || '' === $timestamp) {
            return $none;
        }
        try {
            $then = new \DateTimeImmutable(substr($timestamp, 0, 19), new \DateTimeZone('UTC'));
        } catch (\Exception) {
            return $none;
        }

        return max(0, $now->getTimestamp() - $then->getTimestamp());
    }

    private function version(): string
    {
        $version = @file_get_contents($this->projectDir.'/version.txt');

        return \is_string($version) ? trim($version) : 'unknown';
    }
}
