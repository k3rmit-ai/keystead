<?php

declare(strict_types=1);

namespace Keystead\Tests\Fixtures\Tenancy;

use Keystead\Tenancy\Context\TenantContext;
use Symfony\Component\Messenger\Attribute\AsMessageHandler;

/**
 * Records the tenant context each TenantProbe was handled in.
 */
#[AsMessageHandler]
final class TenantProbeHandler
{
    /** @var array<string, ?string> label => tenant id or null */
    public array $seen = [];

    public function __construct(private readonly TenantContext $context)
    {
    }

    public function __invoke(TenantProbe $probe): void
    {
        $this->seen[$probe->label] = $this->context->currentOrNull()?->value;
        if ($probe->fail) {
            throw new \RuntimeException('Probe failed on purpose.');
        }
    }
}
