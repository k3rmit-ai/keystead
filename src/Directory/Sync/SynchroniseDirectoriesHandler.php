<?php

declare(strict_types=1);

namespace Keystead\Directory\Sync;

use Keystead\Tenancy\Messenger\TenantStamp;
use Keystead\Tenancy\TenantRepository;
use Symfony\Component\Messenger\Attribute\AsMessageHandler;
use Symfony\Component\Messenger\MessageBusInterface;

/**
 * Runs without a tenant (platform scope) and hands one message per
 * directory tenant to the async transport.
 */
#[AsMessageHandler]
final readonly class SynchroniseDirectoriesHandler
{
    public function __construct(
        private TenantRepository $tenants,
        private MessageBusInterface $bus,
    ) {
    }

    public function __invoke(SynchroniseDirectories $message): void
    {
        foreach ($this->tenants->all() as $tenant) {
            if ($tenant->isActive() && $tenant->signInPolicy()->source->isDirectory()) {
                $this->bus->dispatch(new SynchroniseDirectory(), [new TenantStamp($tenant->id()->value)]);
            }
        }
    }
}
