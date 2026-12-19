<?php

declare(strict_types=1);

namespace Keystead\Tenancy;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Crypto\RootKey\RootKeyProvider;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\AdminVisibility;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tenancy\Domain\TenantId;
use Keystead\Tenancy\Domain\TenantPrefix;
use Keystead\Tenancy\Event\TenantCreated;
use Keystead\Tenancy\Key\TenantKeys;
use Psr\Clock\ClockInterface;
use Psr\EventDispatcher\EventDispatcherInterface;

/**
 * Creates a tenant together with its first key, in one transaction, and
 * announces it (TenantCreated) inside that transaction.
 */
final readonly class TenantProvisioner
{
    public function __construct(
        private EntityManagerInterface $entityManager,
        private TenantContext $context,
        private TenantKeys $keys,
        private RootKeyProvider $rootKeys,
        private ClockInterface $clock,
        private EventDispatcherInterface $events,
    ) {
    }

    /**
     * @throws \Keystead\Crypto\RootKey\RootKeyUnavailable before anything is written
     * @throws \InvalidArgumentException                   for an invalid name
     */
    public function create(TenantPrefix $prefix, string $name, AdminVisibility $visibility): Tenant
    {
        // Fail before writing anything when no root key is available.
        $this->rootKeys->ring();
        $tenant = new Tenant(TenantId::generate(), $prefix, $name, $visibility, $this->clock->now());
        $id = $tenant->id();

        $this->entityManager->wrapInTransaction(function () use ($tenant, $id): void {
            $this->entityManager->persist($tenant);
            $this->entityManager->flush();
            $this->context->runAs($id, function () use ($id, $tenant): void {
                $key = $this->keys->createFirst($id);
                $this->entityManager->flush();
                // Inside the tenant's context: listeners may write to the tenant.
                $this->events->dispatch(new TenantCreated($id, $tenant->prefix(), $tenant->adminVisibility(), $key->version()));
            });
        });

        return $tenant;
    }
}
