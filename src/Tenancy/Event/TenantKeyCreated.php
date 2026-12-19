<?php

declare(strict_types=1);

namespace Keystead\Tenancy\Event;

use Keystead\Tenancy\Domain\TenantId;

/**
 * A new tenant key version became active (rotation). Dispatched inside the
 * transaction and the tenant's context.
 */
final readonly class TenantKeyCreated
{
    public function __construct(
        public TenantId $tenantId,
        public int $version,
        public int $retiredVersion,
    ) {
    }
}
