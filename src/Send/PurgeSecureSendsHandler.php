<?php

declare(strict_types=1);

namespace Keystead\Send;

use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\TenantRepository;
use Symfony\Component\Messenger\Attribute\AsMessageHandler;

#[AsMessageHandler]
final readonly class PurgeSecureSendsHandler
{
    public function __construct(
        private TenantRepository $tenants,
        private TenantContext $context,
        private SecureSends $sends,
    ) {
    }

    public function __invoke(PurgeSecureSends $message): void
    {
        foreach ($this->tenants->all() as $tenant) {
            $this->context->runAs($tenant->id(), fn (): int => $this->sends->purgeExpired());
        }
    }
}
