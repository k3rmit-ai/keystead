<?php

declare(strict_types=1);

namespace Keystead\Backup;

use Keystead\Audit\Actor;
use Keystead\Tenancy\Domain\TenantId;
use Symfony\Component\Messenger\Attribute\AsMessageHandler;

/**
 * Backs up one tenant and alerts the operator when the backup fails or
 * fails its check. Failures are recorded and not retried: the next day's
 * backup is the retry.
 */
#[AsMessageHandler]
final readonly class BackUpTenantHandler
{
    public function __construct(
        private TenantBackups $backups,
        private BackupAlert $alert,
    ) {
    }

    public function __invoke(BackUpTenant $message): void
    {
        $tenant = TenantId::fromString($message->tenantId);
        try {
            [, $report] = $this->backups->backUp($tenant, Actor::system('backup'));
        } catch (\Throwable $e) {
            $this->alert->failed($tenant, $e->getMessage());

            return;
        }
        if (!$report->intact()) {
            $this->alert->failed($tenant, implode(' ', $report->problems));
        }
    }
}
