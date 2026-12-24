<?php

declare(strict_types=1);

namespace Keystead\Backup;

use Keystead\Tenancy\TenantRepository;
use Symfony\Component\Messenger\Attribute\AsMessageHandler;
use Symfony\Component\Messenger\MessageBusInterface;

/**
 * One message per tenant, so a failing tenant does not hold up the others
 * and each backup has the worker's full time limit. Disabled tenants are
 * backed up too: they are the ones most likely to be deleted.
 */
#[AsMessageHandler]
final readonly class BackUpAllTenantsHandler
{
    public function __construct(
        private TenantRepository $tenants,
        private MessageBusInterface $bus,
    ) {
    }

    public function __invoke(BackUpAllTenants $message): void
    {
        foreach ($this->tenants->all() as $tenant) {
            $this->bus->dispatch(new BackUpTenant($tenant->id()->value));
        }
    }
}
