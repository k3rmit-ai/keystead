<?php

declare(strict_types=1);

namespace Keystead\Tenancy\Context;

/**
 * Tenant data was accessed while no tenant was selected. This is always a
 * programming error: code that touches tenant data must run inside a tenant
 * context, so the access fails instead of returning another tenant's rows.
 */
final class NoTenantContext extends \LogicException
{
}
