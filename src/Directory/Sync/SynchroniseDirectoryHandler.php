<?php

declare(strict_types=1);

namespace Keystead\Directory\Sync;

use Keystead\Audit\Actor;
use Psr\Log\LoggerInterface;
use Symfony\Component\Messenger\Attribute\AsMessageHandler;

/**
 * Runs in the stamped tenant's context (TenantMiddleware). A directory
 * that cannot be read is reported by the synchronisation itself, not
 * retried: the next run is 15 minutes away.
 */
#[AsMessageHandler]
final readonly class SynchroniseDirectoryHandler
{
    public function __construct(
        private DirectorySync $sync,
        private LoggerInterface $logger,
    ) {
    }

    public function __invoke(SynchroniseDirectory $message): void
    {
        $report = $this->sync->run(Actor::system('directory-sync'));
        if (SyncReport::OK !== $report->status && SyncReport::SKIPPED !== $report->status) {
            $this->logger->warning('Directory synchronisation did not change anything.', ['status' => $report->status, 'reason' => $report->reason]);
        }
    }
}
