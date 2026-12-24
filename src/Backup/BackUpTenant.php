<?php

declare(strict_types=1);

namespace Keystead\Backup;

/**
 * Back up one tenant in the worker (ADR 0042).
 */
final readonly class BackUpTenant
{
    public function __construct(public string $tenantId)
    {
    }
}
