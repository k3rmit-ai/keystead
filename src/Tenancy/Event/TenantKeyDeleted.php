<?php

declare(strict_types=1);

namespace Keystead\Tenancy\Event;

use Keystead\Tenancy\Domain\TenantId;

/**
 * A retired tenant key version was deleted after re-encryption. Dispatched
 * inside the transaction and the tenant's context.
 */
final readonly class TenantKeyDeleted
{
    public function __construct(
        public TenantId $tenantId,
        public int $version,
        public int $reencrypted,
    ) {
    }
}
