<?php

declare(strict_types=1);

namespace Keystead\Vault\Retention;

use Keystead\Tenancy\TenantRepository;
use Psr\Log\LoggerInterface;
use Symfony\Component\Messenger\Attribute\AsMessageHandler;

#[AsMessageHandler]
final readonly class PruneAllItemVersionsHandler
{
    public function __construct(
        private TenantRepository $tenants,
        private VersionRetention $retention,
        private LoggerInterface $logger,
    ) {
    }

    public function __invoke(PruneAllItemVersions $message): void
    {
        foreach ($this->tenants->all() as $tenant) {
            if (null === $tenant->versionKeepCount() && null === $tenant->versionKeepDays()) {
                continue;
            }
            try {
                $this->retention->prune($tenant->id());
            } catch (\Throwable $e) {
                $this->logger->error('Version retention failed', ['tenant' => $tenant->id()->value, 'exception_class' => $e::class]);
            }
        }
    }
}
