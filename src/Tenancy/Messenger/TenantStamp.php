<?php

declare(strict_types=1);

namespace Keystead\Tenancy\Messenger;

use Symfony\Component\Messenger\Stamp\StampInterface;

/**
 * The tenant a message was dispatched for. Added automatically by
 * TenantMiddleware when a message is sent inside a tenant context.
 */
final readonly class TenantStamp implements StampInterface
{
    public function __construct(public string $tenantId)
    {
    }
}
