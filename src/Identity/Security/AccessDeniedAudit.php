<?php

declare(strict_types=1);

namespace Keystead\Identity\Security;

use Keystead\Audit\Actor;
use Keystead\Audit\ActorType;
use Keystead\Audit\AuditTrail;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\TenantId;
use Psr\Cache\CacheItemPoolInterface;
use Psr\Log\LoggerInterface;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;
use Symfony\Component\HttpKernel\Event\ExceptionEvent;
use Symfony\Component\HttpKernel\Exception\HttpExceptionInterface;
use Symfony\Component\HttpKernel\KernelEvents;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;
use Symfony\Component\Security\Core\Exception\AccessDeniedException;

/**
 * Records "access.denied" in the audit chain when a signed-in account is
 * refused a page (HTTP 403; ASVS V16.3.2): in the tenant's chain for tenant
 * accounts, in the platform chain for platform administrators. Refusals in
 * the vault are recorded by the vault itself (item.access_denied,
 * folder.access_denied) and answer 404 (ADR 0020).
 *
 * At most one event per account and route per minute, so repeated attempts
 * cannot flood the chain; every refusal is also written to the security
 * log. A failure to record never changes the response.
 */
#[AsEventListener(event: KernelEvents::EXCEPTION, priority: -64)]
final readonly class AccessDeniedAudit
{
    public const string ACTION = 'access.denied';
    private const int THROTTLE_SECONDS = 60;

    public function __construct(
        private TokenStorageInterface $tokens,
        private AuditTrail $audit,
        private TenantContext $context,
        private CacheItemPoolInterface $cacheApp,
        private LoggerInterface $keysteadSecurityLogger,
    ) {
    }

    public function __invoke(ExceptionEvent $event): void
    {
        if (!$event->isMainRequest() || !self::isDenial($event->getThrowable())) {
            return;
        }
        $account = $this->tokens->getToken()?->getUser();
        if (!$account instanceof AuthenticatedAccount) {
            return;
        }
        $request = $event->getRequest();
        $route = $request->attributes->get('_route');
        $route = \is_string($route) ? $route : '';
        $this->keysteadSecurityLogger->warning('Access denied', [
            'event' => self::ACTION,
            'account_id' => $account->accountId,
            'tenant_id' => $account->tenantId,
            'route' => $route,
            'method' => $request->getMethod(),
            'client_ip' => $request->getClientIp(),
        ]);
        try {
            $item = $this->cacheApp->getItem('keystead_access_denied_'.hash('sha256', $account->accountId.'|'.$route));
            if ($item->isHit()) {
                return;
            }
            $context = ['route' => $route, 'method' => $request->getMethod()];
            if (null === $account->tenantId) {
                $this->audit->recordPlatformEvent(self::ACTION, Actor::of(ActorType::PlatformAdmin, $account->accountId, $account->label), $context);
            } else {
                $this->context->runAs(TenantId::fromString($account->tenantId), fn () => $this->audit->recordTenantEvent(self::ACTION, Actor::of(ActorType::User, $account->accountId, $account->label), $context));
            }
            $this->cacheApp->save($item->set(true)->expiresAfter(self::THROTTLE_SECONDS));
        } catch (\Throwable $e) {
            $this->keysteadSecurityLogger->error('Access denial could not be audited', ['exception_class' => $e::class]);
        }
    }

    private static function isDenial(\Throwable $throwable): bool
    {
        return $throwable instanceof AccessDeniedException
            || ($throwable instanceof HttpExceptionInterface && 403 === $throwable->getStatusCode());
    }
}
