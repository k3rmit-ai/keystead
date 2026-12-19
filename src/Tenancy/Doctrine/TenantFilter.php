<?php

declare(strict_types=1);

namespace Keystead\Tenancy\Doctrine;

use Doctrine\ORM\Mapping\ClassMetadata;
use Doctrine\ORM\Query\Filter\SQLFilter;
use Keystead\Tenancy\Context\NoTenantContext;
use Keystead\Tenancy\Domain\TenantOwned;

/**
 * Restricts every ORM query on a TenantOwned entity to the current tenant.
 *
 * The filter is always enabled; TenantContext sets its parameter. Without a
 * tenant the query fails with NoTenantContext rather than returning rows of
 * all tenants. Code that legitimately works across tenants (platform jobs)
 * must select each tenant in turn with TenantContext::runAs().
 *
 * This is one of two independent checks: the access-control layer checks
 * the tenant again for every object it hands out.
 */
final class TenantFilter extends SQLFilter
{
    public const string NAME = 'tenant';
    public const string PARAMETER = 'tenant_id';
    public const string FIELD = 'tenantId';

    public function addFilterConstraint(ClassMetadata $targetEntity, string $targetTableAlias): string
    {
        if (!$targetEntity->getReflectionClass()->implementsInterface(TenantOwned::class)) {
            return '';
        }
        if (!$this->hasParameter(self::PARAMETER)) {
            throw new NoTenantContext(\sprintf('Query on tenant-owned entity %s without a tenant.', $targetEntity->getName()));
        }

        return \sprintf('%s.%s = %s', $targetTableAlias, $targetEntity->getColumnName(self::FIELD), $this->getParameter(self::PARAMETER));
    }
}
