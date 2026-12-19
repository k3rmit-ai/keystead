<?php

declare(strict_types=1);

namespace Keystead\Audit;

use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Event\TenantAdminVisibilityChanged;
use Keystead\Tenancy\Event\TenantCreated;
use Keystead\Tenancy\Event\TenantDeleted;
use Keystead\Tenancy\Event\TenantDisabled;
use Keystead\Tenancy\Event\TenantEnabled;
use Keystead\Tenancy\Event\TenantKeyCreated;
use Keystead\Tenancy\Event\TenantKeyDeleted;
use Keystead\Tenancy\Event\TenantKeysRewrapped;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;

/**
 * Records tenant lifecycle and key events. The events are dispatched inside
 * the transactions that made the changes, so records and changes commit
 * together.
 *
 * Tenant administration happens on the command line for now; the actor is
 * the operating system user. The web administration will pass its user.
 */
final readonly class TenancyAuditSubscriber
{
    public function __construct(
        private AuditTrail $trail,
        private TenantContext $context,
        private ActorProvider $actors,
    ) {
    }

    #[AsEventListener]
    public function onTenantCreated(TenantCreated $event): void
    {
        $context = ['prefix' => $event->prefix->value, 'admin_visibility' => $event->adminVisibility->value, 'key_version' => $event->keyVersion];
        $actor = $this->actors->current();
        $this->trail->recordPlatformEvent('tenant.created', $actor, $context, 'tenant', $event->tenantId->value);
        // First event of the tenant's own chain.
        $this->context->runAs($event->tenantId, fn () => $this->trail->recordTenantEvent('tenant.created', $actor, $context, 'tenant', $event->tenantId->value));
    }

    #[AsEventListener]
    public function onTenantDisabled(TenantDisabled $event): void
    {
        $this->trail->recordPlatformEvent('tenant.disabled', $this->actors->current(), ['prefix' => $event->prefix->value], 'tenant', $event->tenantId->value);
    }

    #[AsEventListener]
    public function onTenantEnabled(TenantEnabled $event): void
    {
        $this->trail->recordPlatformEvent('tenant.enabled', $this->actors->current(), ['prefix' => $event->prefix->value], 'tenant', $event->tenantId->value);
    }

    #[AsEventListener]
    public function onAdminVisibilityChanged(TenantAdminVisibilityChanged $event): void
    {
        $context = ['prefix' => $event->prefix->value, 'from' => $event->from->value, 'to' => $event->to->value];
        $actor = $this->actors->current();
        $this->trail->recordPlatformEvent('tenant.admin_visibility_changed', $actor, $context, 'tenant', $event->tenantId->value);
        // Tenant admins see it in their own chain as well.
        $this->context->runAs($event->tenantId, fn () => $this->trail->recordTenantEvent('tenant.admin_visibility_changed', $actor, $context, 'tenant', $event->tenantId->value));
    }

    #[AsEventListener]
    public function onTenantDeleted(TenantDeleted $event): void
    {
        // The tenant's own chain is deleted with it; the platform chain keeps the fact.
        $this->trail->recordPlatformEvent('tenant.deleted', $this->actors->current(), ['prefix' => $event->prefix->value], 'tenant', $event->tenantId->value);
    }

    #[AsEventListener]
    public function onTenantKeyCreated(TenantKeyCreated $event): void
    {
        $this->trail->recordTenantEvent('tenant_key.rotated', $this->actors->current(), ['key_version' => $event->version, 'retired_version' => $event->retiredVersion], 'tenant_key', (string) $event->version);
    }

    #[AsEventListener]
    public function onTenantKeyDeleted(TenantKeyDeleted $event): void
    {
        $this->trail->recordTenantEvent('tenant_key.deleted', $this->actors->current(), ['key_version' => $event->version, 'reencrypted' => $event->reencrypted], 'tenant_key', (string) $event->version);
    }

    #[AsEventListener]
    public function onTenantKeysRewrapped(TenantKeysRewrapped $event): void
    {
        $this->trail->recordTenantEvent('tenant_key.rewrapped', $this->actors->current(), ['root_key_id' => $event->rootKeyId, 'count' => $event->count]);
    }
}
