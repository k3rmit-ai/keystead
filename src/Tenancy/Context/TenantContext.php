<?php

declare(strict_types=1);

namespace Keystead\Tenancy\Context;

use Doctrine\ORM\EntityManagerInterface;
use Doctrine\Persistence\ManagerRegistry;
use Keystead\Tenancy\Doctrine\TenantFilter;
use Keystead\Tenancy\Domain\TenantId;
use Symfony\Contracts\Service\ResetInterface;

/**
 * The tenant the current request or message works for.
 *
 * Every change is pushed into the Doctrine tenant filter, so ORM queries
 * follow the context. Without a context the filter has no tenant and any
 * query on tenant-owned entities fails (see TenantFilter).
 *
 * When the tenant changes, the entity managers are cleared: entities loaded
 * for one tenant would otherwise be returned from the identity map, without
 * any filter, after switching to another. Flush before switching; entities
 * loaded before the switch are detached afterwards.
 *
 * The context is reset between requests and between Messenger messages
 * (kernel.reset), so a long-running worker cannot carry a tenant over.
 */
final class TenantContext implements ResetInterface
{
    private ?TenantId $current = null;

    public function __construct(private readonly ManagerRegistry $doctrine)
    {
    }

    public function has(): bool
    {
        return null !== $this->current;
    }

    /**
     * @throws NoTenantContext
     */
    public function current(): TenantId
    {
        return $this->current ?? throw new NoTenantContext('No tenant is selected.');
    }

    public function currentOrNull(): ?TenantId
    {
        return $this->current;
    }

    /**
     * Selects the tenant for the rest of the request or message. Switching to
     * a different tenant this way is refused; use runAs() for that.
     *
     * @throws TenantContextViolation
     */
    public function enter(TenantId $tenant): void
    {
        if (null !== $this->current && !$this->current->equals($tenant)) {
            throw new TenantContextViolation('A different tenant is already selected.');
        }
        $this->switchTo($tenant);
    }

    /**
     * Runs $callback for $tenant and restores the previous context afterwards,
     * also when $callback throws.
     *
     * @template T
     *
     * @param callable(): T $callback
     *
     * @return T
     */
    public function runAs(TenantId $tenant, callable $callback): mixed
    {
        $previous = $this->current;
        $this->switchTo($tenant);
        try {
            return $callback();
        } finally {
            $this->switchTo($previous);
        }
    }

    /**
     * Runs $callback with no tenant selected (platform scope) and restores the
     * previous context afterwards.
     *
     * @template T
     *
     * @param callable(): T $callback
     *
     * @return T
     */
    public function runWithoutTenant(callable $callback): mixed
    {
        $previous = $this->current;
        $this->switchTo(null);
        try {
            return $callback();
        } finally {
            $this->switchTo($previous);
        }
    }

    public function clear(): void
    {
        $this->switchTo(null);
    }

    public function reset(): void
    {
        $this->switchTo(null);
    }

    private function switchTo(?TenantId $tenant): void
    {
        $changed = !(null === $tenant ? null === $this->current : (null !== $this->current && $this->current->equals($tenant)));
        $this->current = $tenant;

        foreach ($this->doctrine->getManagers() as $manager) {
            if (!$manager instanceof EntityManagerInterface) {
                continue;
            }
            if (!$manager->getFilters()->has(TenantFilter::NAME)) {
                throw new \LogicException('Every entity manager must configure the tenant filter.');
            }
            if ($changed) {
                $manager->clear();
            }
            $filters = $manager->getFilters();
            // Re-create the filter so a cleared context leaves no parameter
            // behind: SQLFilter has no way to remove one.
            if ($filters->isEnabled(TenantFilter::NAME)) {
                $filters->disable(TenantFilter::NAME);
            }
            $filter = $filters->enable(TenantFilter::NAME);
            if (null !== $tenant) {
                $filter->setParameter(TenantFilter::PARAMETER, $tenant->value);
            }
        }
    }
}
