<?php

declare(strict_types=1);

namespace Keystead\Tenancy\Key;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\TenantRepository;

/**
 * Re-wraps every tenant key with the primary root key, one tenant per
 * transaction. Idempotent: run it again after an interruption.
 */
final readonly class RootKeyRewrap
{
    public function __construct(
        private EntityManagerInterface $entityManager,
        private TenantContext $context,
        private TenantRepository $tenants,
        private TenantKeys $keys,
    ) {
    }

    /**
     * @return int number of re-wrapped keys
     */
    public function run(): int
    {
        $rewrapped = 0;
        $ids = array_map(static fn ($tenant) => $tenant->id(), $this->tenants->all());
        foreach ($ids as $id) {
            $rewrapped += $this->context->runAs($id, fn (): int => $this->entityManager->wrapInTransaction(function (): int {
                $count = 0;
                foreach ($this->keys->all() as $key) {
                    $count += $this->keys->rewrap($key) ? 1 : 0;
                }

                return $count;
            }));
        }

        return $rewrapped;
    }
}
