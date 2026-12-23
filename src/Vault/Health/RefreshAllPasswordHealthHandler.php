<?php

declare(strict_types=1);

namespace Keystead\Vault\Health;

use Keystead\Tenancy\Messenger\TenantStamp;
use Keystead\Tenancy\TenantRepository;
use Symfony\Component\Messenger\Attribute\AsMessageHandler;
use Symfony\Component\Messenger\MessageBusInterface;

#[AsMessageHandler]
final readonly class RefreshAllPasswordHealthHandler
{
    public function __construct(
        private TenantRepository $tenants,
        private MessageBusInterface $bus,
    ) {
    }

    public function __invoke(RefreshAllPasswordHealth $message): void
    {
        foreach ($this->tenants->all() as $tenant) {
            if ($tenant->isActive()) {
                $this->bus->dispatch(new RefreshPasswordHealth(), [new TenantStamp($tenant->id()->value)]);
            }
        }
    }
}
