<?php

declare(strict_types=1);

namespace Keystead\Tenancy\Event;

use Keystead\Tenancy\Domain\AdminVisibility;
use Keystead\Tenancy\Domain\TenantId;
use Keystead\Tenancy\Domain\TenantPrefix;

final readonly class TenantAdminVisibilityChanged extends TenantLifecycleEvent
{
    public function __construct(
        TenantId $tenantId,
        TenantPrefix $prefix,
        public AdminVisibility $from,
        public AdminVisibility $to,
    ) {
        parent::__construct($tenantId, $prefix);
    }
}
