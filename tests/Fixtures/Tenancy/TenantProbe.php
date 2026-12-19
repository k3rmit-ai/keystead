<?php

declare(strict_types=1);

namespace Keystead\Tests\Fixtures\Tenancy;

/**
 * Test message routed to the async transport in the test environment.
 */
final readonly class TenantProbe
{
    public function __construct(public string $label, public bool $fail = false, public ?string $spawn = null)
    {
    }
}
