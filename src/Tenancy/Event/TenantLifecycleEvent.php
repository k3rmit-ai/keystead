<?php

declare(strict_types=1);

namespace Keystead\Tenancy\Event;

use Keystead\Tenancy\Domain\TenantId;
use Keystead\Tenancy\Domain\TenantPrefix;

/**
 * Something happened to a tenant. Dispatched inside the transaction that
 * made the change, so listeners (the audit trail) commit or roll back with
 * it. Listeners must not dispatch messages, call other systems or switch to
 * another tenant (that would clear the entity manager mid-transaction).
 */
abstract readonly class TenantLifecycleEvent
{
    public function __construct(
        public TenantId $tenantId,
        public TenantPrefix $prefix,
    ) {
    }
}
