<?php

declare(strict_types=1);

namespace Keystead\Tests\Fixtures\Tenancy;

use Keystead\Tenancy\Context\TenantContext;
use Symfony\Component\Messenger\Attribute\AsMessageHandler;
use Symfony\Component\Messenger\MessageBusInterface;
use Symfony\Component\Messenger\Stamp\DispatchAfterCurrentBusStamp;

/**
 * Records the tenant context each TenantProbe was handled in.
 */
#[AsMessageHandler]
final class TenantProbeHandler
{
    /** @var array<string, ?string> label => tenant id or null */
    public array $seen = [];

    public function __construct(
        private readonly TenantContext $context,
        private readonly MessageBusInterface $bus,
    ) {
    }

    public function __invoke(TenantProbe $probe): void
    {
        $this->seen[$probe->label] = $this->context->currentOrNull()?->value;
        if (null !== $probe->spawn) {
            // Deferred until this handler is done, like a domain event.
            $this->bus->dispatch(new TenantProbe($probe->spawn), [new DispatchAfterCurrentBusStamp()]);
        }
        if ($probe->fail) {
            throw new \RuntimeException('Probe failed on purpose.');
        }
    }
}
