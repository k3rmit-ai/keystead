<?php

declare(strict_types=1);

namespace Keystead\Tenancy;

use Doctrine\DBAL\LockMode;
use Doctrine\ORM\EntityManagerInterface;
use Keystead\Tenancy\Domain\AdminVisibility;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tenancy\Event\TenantAdminVisibilityChanged;
use Keystead\Tenancy\Event\TenantDeleted;
use Keystead\Tenancy\Event\TenantDisabled;
use Keystead\Tenancy\Event\TenantEnabled;
use Psr\Clock\ClockInterface;
use Psr\EventDispatcher\EventDispatcherInterface;

/**
 * Disables, enables and deletes tenants. Each change and its event (and so
 * its audit record) are committed together.
 */
final readonly class TenantLifecycle
{
    public function __construct(
        private EntityManagerInterface $entityManager,
        private EventDispatcherInterface $events,
        private ClockInterface $clock,
        private TenantDataEraser $eraser,
    ) {
    }

    /**
     * @return bool false when the tenant already was disabled
     */
    public function disable(Tenant $tenant): bool
    {
        return $this->entityManager->wrapInTransaction(function () use ($tenant): bool {
            // Re-read under a row lock: a concurrent run must not record it twice.
            $this->entityManager->refresh($tenant, LockMode::PESSIMISTIC_WRITE);
            if (!$tenant->isActive()) {
                return false;
            }
            $tenant->disable($this->clock->now());
            $this->entityManager->flush();
            $this->events->dispatch(new TenantDisabled($tenant->id(), $tenant->prefix()));

            return true;
        });
    }

    /**
     * @return bool false when the tenant already was active
     */
    public function enable(Tenant $tenant): bool
    {
        return $this->entityManager->wrapInTransaction(function () use ($tenant): bool {
            $this->entityManager->refresh($tenant, LockMode::PESSIMISTIC_WRITE);
            if ($tenant->isActive()) {
                return false;
            }
            $tenant->enable();
            $this->entityManager->flush();
            $this->events->dispatch(new TenantEnabled($tenant->id(), $tenant->prefix()));

            return true;
        });
    }

    /**
     * Changes whether the tenant's administrators may read all secrets
     * (ADR 0009). Command line only; audited in both chains.
     *
     * @return bool false when it already had that value
     */
    public function changeAdminVisibility(Tenant $tenant, AdminVisibility $visibility): bool
    {
        return $this->entityManager->wrapInTransaction(function () use ($tenant, $visibility): bool {
            $this->entityManager->refresh($tenant, LockMode::PESSIMISTIC_WRITE);
            $from = $tenant->adminVisibility();
            if ($from === $visibility) {
                return false;
            }
            $tenant->changeAdminVisibility($visibility);
            $this->entityManager->flush();
            $this->events->dispatch(new TenantAdminVisibilityChanged($tenant->id(), $tenant->prefix(), $from, $visibility));

            return true;
        });
    }

    /**
     * Deletes the tenant with all of its rows and keys if it is disabled,
     * decided under a row lock (a concurrent enable wins).
     *
     * @return bool false when the tenant is active
     */
    public function deleteIfDisabled(Tenant $tenant): bool
    {
        $id = $tenant->id();
        $prefix = $tenant->prefix();

        return $this->entityManager->wrapInTransaction(function () use ($tenant, $id, $prefix): bool {
            $this->entityManager->refresh($tenant, LockMode::PESSIMISTIC_WRITE);
            if ($tenant->isActive()) {
                return false;
            }
            $this->eraser->erase($id);
            $this->entityManager->remove($tenant);
            $this->entityManager->flush();
            $this->events->dispatch(new TenantDeleted($id, $prefix));

            return true;
        });
    }

    /**
     * Deletes a disabled tenant with all of its rows and keys.
     */
    public function delete(Tenant $tenant): void
    {
        if ($tenant->isActive()) {
            throw new \LogicException('Only disabled tenants can be deleted.');
        }
        $id = $tenant->id();
        $prefix = $tenant->prefix();
        $this->entityManager->wrapInTransaction(function () use ($tenant, $id, $prefix): void {
            // Explicitly, not only by cascade: see TenantDataEraser.
            $this->eraser->erase($id);
            $this->entityManager->remove($tenant);
            $this->entityManager->flush();
            $this->events->dispatch(new TenantDeleted($id, $prefix));
        });
    }
}
