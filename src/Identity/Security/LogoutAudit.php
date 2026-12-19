<?php

declare(strict_types=1);

namespace Keystead\Identity\Security;

use Keystead\Audit\Actor;
use Keystead\Audit\ActorType;
use Keystead\Audit\AuditTrail;
use Keystead\Tenancy\Context\TenantContext;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;
use Symfony\Component\Security\Http\Event\LogoutEvent;

/**
 * Records sign-outs.
 */
#[AsEventListener]
final readonly class LogoutAudit
{
    public function __construct(
        private AuditTrail $trail,
        private TenantContext $context,
    ) {
    }

    public function __invoke(LogoutEvent $event): void
    {
        $user = $event->getToken()?->getUser();
        if (!$user instanceof AuthenticatedAccount) {
            return;
        }
        if ($user->isPlatformAdmin()) {
            $this->trail->recordPlatformEvent('platform_admin.logout', Actor::of(ActorType::PlatformAdmin, $user->accountId, $user->label), [], 'platform_admin', $user->accountId);
        } elseif ($this->context->has()) {
            $this->trail->recordTenantEvent('session.logout', Actor::of(ActorType::User, $user->accountId, $user->label), [], 'user', $user->accountId);
        }
    }
}
