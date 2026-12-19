<?php

declare(strict_types=1);

namespace Keystead\Tenancy\Event;

use Keystead\Tenancy\Domain\TenantId;

/**
 * A tenant's keys were re-wrapped with the primary root key. Dispatched
 * inside the transaction and the tenant's context.
 */
final readonly class TenantKeysRewrapped
{
    public function __construct(
        public TenantId $tenantId,
        public string $rootKeyId,
        public int $count,
    ) {
    }
}
