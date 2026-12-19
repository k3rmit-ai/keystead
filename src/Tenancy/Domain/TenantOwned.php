<?php

declare(strict_types=1);

namespace Keystead\Tenancy\Domain;

/**
 * Marks an entity that belongs to exactly one tenant.
 *
 * The entity must map a non-nullable property `tenantId` to the column
 * `tenant_id` (enforced by tests/Architecture). Every ORM query on such an
 * entity is restricted to the current tenant by the Doctrine filter, and
 * persisting, updating or removing it outside its tenant's context fails.
 */
interface TenantOwned
{
    public function tenantId(): TenantId;
}
