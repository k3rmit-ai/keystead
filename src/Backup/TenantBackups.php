<?php

declare(strict_types=1);

namespace Keystead\Backup;

use Keystead\Audit\Actor;
use Keystead\Audit\AuditTrail;
use Keystead\Tenancy\Domain\TenantId;
use Psr\Log\LoggerInterface;
use Symfony\Component\DependencyInjection\Attribute\Autowire;

/**
 * Backs up a tenant, checks the new file completely (the restore test,
 * without writing) and keeps the newest KEYSTEAD_BACKUP_KEEP backups of the
 * tenant. Every outcome is recorded in the platform audit chain.
 */
final readonly class TenantBackups
{
    public function __construct(
        private TenantBackupWriter $writer,
        private BackupVerifier $verifier,
        private AuditTrail $audit,
        private LoggerInterface $logger,
        #[Autowire('%env(KEYSTEAD_BACKUP_DIR)%')]
        private string $directory,
        #[Autowire('%env(int:KEYSTEAD_BACKUP_KEEP)%')]
        private int $keep,
    ) {
    }

    public function directory(): string
    {
        return rtrim($this->directory, '/');
    }

    /**
     * @return array{BackupResult, BackupReport}
     *
     * @throws \Throwable when the backup could not be written; recorded first
     */
    public function backUp(TenantId $tenant, Actor $actor, ?string $directory = null): array
    {
        $directory ??= $this->directory();
        try {
            $result = $this->writer->create($tenant, $directory);
        } catch (\Throwable $e) {
            $this->logger->error('Tenant backup failed', ['tenant' => $tenant->value, 'exception_class' => $e::class]);
            $this->audit->recordPlatformEvent('tenant.backup_failed', $actor, ['reason' => self::reason($e)], 'tenant', $tenant->value);
            throw $e;
        }
        $report = $this->verifier->verify($result->path);
        $context = [
            'prefix' => $result->prefix,
            'file' => basename($result->path),
            'bytes' => $result->bytes,
            'rows' => array_sum($result->counts),
            'verified' => $report->intact(),
        ];
        if ($report->intact()) {
            $this->audit->recordPlatformEvent('tenant.backup_created', $actor, $context, 'tenant', $tenant->value);
            $this->prune($tenant, $directory);
        } else {
            $this->logger->error('Tenant backup failed its check', ['tenant' => $tenant->value, 'problems' => $report->problems]);
            $this->audit->recordPlatformEvent('tenant.backup_failed', $actor, $context + ['reason' => AuditReason::limit(implode(' ', $report->problems))], 'tenant', $tenant->value);
        }

        return [$result, $report];
    }

    /**
     * Backups of the tenant in the directory, newest first.
     *
     * @return list<string>
     */
    public function list(TenantId $tenant, ?string $directory = null): array
    {
        $files = glob(($directory ?? $this->directory()).'/keystead-tenant-'.$tenant->value.'-*'.BackupFile::EXTENSION);
        if (false === $files) {
            return [];
        }
        rsort($files, \SORT_STRING);

        return $files;
    }

    private function prune(TenantId $tenant, string $directory): void
    {
        foreach (\array_slice($this->list($tenant, $directory), max(1, $this->keep)) as $old) {
            @unlink($old);
        }
    }

    private static function reason(\Throwable $e): string
    {
        return AuditReason::limit($e instanceof \RuntimeException || $e instanceof \LogicException ? $e->getMessage() : $e::class);
    }
}
