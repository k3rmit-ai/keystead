<?php

declare(strict_types=1);

namespace Keystead\Vault\Message;

use Keystead\Tenancy\Event\TenantAdminVisibilityChanged;
use Keystead\Tenancy\Messenger\TenantStamp;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;
use Symfony\Component\Messenger\MessageBusInterface;

/**
 * Administrator visibility decides whether item keys are sealed to the
 * administrator group (ADR 0019). When it changes, every item of the
 * tenant is re-sealed in the background, after the change has committed.
 */
final readonly class AdminVisibilitySubscriber
{
    public function __construct(private MessageBusInterface $bus)
    {
    }

    #[AsEventListener]
    public function onChange(TenantAdminVisibilityChanged $event): void
    {
        $this->bus->dispatch(new ResealVault('admin visibility '.$event->to->value), [new TenantStamp($event->tenantId->value)]);
    }
}
