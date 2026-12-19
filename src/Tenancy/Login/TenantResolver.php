<?php

declare(strict_types=1);

namespace Keystead\Tenancy\Login;

use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tenancy\TenantRepository;

/**
 * Finds the tenant a login belongs to. Returns null for an unknown or
 * disabled tenant; the caller must answer exactly as for a wrong password,
 * so tenants cannot be discovered through the login form. That includes
 * timing: the caller still verifies the password against a dummy hash of
 * the same cost.
 */
final readonly class TenantResolver
{
    public function __construct(private TenantRepository $tenants)
    {
    }

    public function resolve(LoginName $login): ?Tenant
    {
        $tenant = $this->tenants->findByPrefix($login->prefix);

        return null !== $tenant && $tenant->isActive() ? $tenant : null;
    }
}
