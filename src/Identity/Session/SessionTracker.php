<?php

declare(strict_types=1);

namespace Keystead\Identity\Session;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Security\AuthenticatedAccount;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Session\FlashBagAwareSessionInterface;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\KernelEvents;
use Symfony\Component\Routing\Generator\UrlGeneratorInterface;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;
use Symfony\Component\Security\Http\Event\LoginSuccessEvent;
use Symfony\Component\Security\Http\Event\LogoutEvent;

/**
 * Keeps the session registry in step with the sessions of tenant users
 * (ADR 0034): a sign-in starts an entry, every request checks that it was
 * not ended (by the user from another device, or by an administrator),
 * signing out ends it. Sessions from before the registry get an entry on
 * their next request.
 */
final readonly class SessionTracker
{
    public const string SESSION_KEY = '_keystead_session_ref';

    public function __construct(
        private SessionRegistry $registry,
        private EntityManagerInterface $entityManager,
        private TokenStorageInterface $tokens,
        private UrlGeneratorInterface $urls,
    ) {
    }

    #[AsEventListener]
    public function onLoginSuccess(LoginSuccessEvent $event): void
    {
        $user = $this->tenantUser($event->getUser());
        if (null !== $user) {
            $request = $event->getRequest();
            $request->getSession()->set(self::SESSION_KEY, ['user' => $user->id(), 'entry' => $this->start($user, $request)]);
        }
    }

    #[AsEventListener]
    public function onLogout(LogoutEvent $event): void
    {
        $user = $this->tenantUser($event->getToken()?->getUser());
        $ref = $this->currentRef($event->getRequest(), $user);
        if (null !== $user && null !== $ref) {
            $this->registry->end($user, $ref);
        }
    }

    /** After the firewall and SessionGuard. */
    #[AsEventListener(event: KernelEvents::REQUEST, priority: -1)]
    public function onRequest(RequestEvent $event): void
    {
        if (!$event->isMainRequest() || null !== $event->getResponse()) {
            return;
        }
        $user = $this->tenantUser($this->tokens->getToken()?->getUser());
        if (null === $user) {
            return;
        }
        $request = $event->getRequest();
        $session = $request->getSession();
        $ref = $this->currentRef($request, $user);
        if (null === $ref) {
            // A session from before the registry, or one whose user changed
            // without a sign-in event; an entry of this user that was ended
            // or removed is never replaced (checked below).
            $session->set(self::SESSION_KEY, ['user' => $user->id(), 'entry' => $this->start($user, $request)]);

            return;
        }
        if (!$this->registry->check($user, $ref)) {
            $this->tokens->setToken(null);
            $session->invalidate();
            if ($session instanceof FlashBagAwareSessionInterface) {
                $session->getFlashBag()->add('login_error', 'sessions.ended_elsewhere');
            }
            $event->setResponse(new RedirectResponse($this->urls->generate('login')));
        }
    }

    /**
     * The registry entry of this session, if it belongs to $user (default:
     * the signed-in user).
     */
    public function currentRef(Request $request, ?TenantUser $user = null): ?string
    {
        $user ??= $this->tenantUser($this->tokens->getToken()?->getUser());
        $stored = $request->hasSession() ? $request->getSession()->get(self::SESSION_KEY) : null;
        if (null === $user || !\is_array($stored) || ($stored['user'] ?? null) !== $user->id()) {
            return null;
        }
        $entry = $stored['entry'] ?? null;

        return \is_string($entry) ? $entry : null;
    }

    private function start(TenantUser $user, Request $request): string
    {
        return $this->registry->start($user, $request->getClientIp(), $request->headers->get('User-Agent', ''));
    }

    private function tenantUser(mixed $user): ?TenantUser
    {
        if (!$user instanceof AuthenticatedAccount || $user->isPlatformAdmin()) {
            return null;
        }
        $account = $this->entityManager->find(TenantUser::class, $user->accountId);

        return $account instanceof TenantUser ? $account : null;
    }
}
