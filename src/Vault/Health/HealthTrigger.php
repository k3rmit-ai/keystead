<?php

declare(strict_types=1);

namespace Keystead\Vault\Health;

use Keystead\Audit\AuditRecorded;
use Keystead\Tenancy\Messenger\TenantStamp;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;
use Symfony\Component\Messenger\MessageBusInterface;

/**
 * Queues the analysis when secrets change (ADR 0040): in the transaction
 * of the change, so the worker sees it committed.
 */
final readonly class HealthTrigger
{
    private const array ACTIONS = ['item.created', 'item.secrets_saved', 'item.version_restored', 'vault.imported'];

    public function __construct(private MessageBusInterface $bus)
    {
    }

    #[AsEventListener]
    public function onAuditRecorded(AuditRecorded $event): void
    {
        if (null !== $event->tenantId && \in_array($event->record->action, self::ACTIONS, true)) {
            $this->bus->dispatch(new RefreshPasswordHealth(), [new TenantStamp($event->tenantId)]);
        }
    }
}
