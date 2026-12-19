<?php

declare(strict_types=1);

namespace Keystead\Identity\Security;

use Symfony\Component\EventDispatcher\Attribute\AsEventListener;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\KernelEvents;
use Symfony\Component\Routing\Generator\UrlGeneratorInterface;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;

/**
 * Runs after the firewall on every request of a signed-in account:
 *
 * - ends the session after 30 minutes without activity or 12 hours in total;
 * - accounts that must use a second factor but have none set up can only
 *   reach the setup page and sign out.
 */
#[AsEventListener(event: KernelEvents::REQUEST, priority: 0)]
final readonly class SessionGuard
{
    public const int IDLE_SECONDS = 1800;
    public const int ABSOLUTE_SECONDS = 43200;

    private const array SETUP_ROUTES = ['account_second_factor', 'platform_account_second_factor', 'logout', 'platform_logout'];

    public function __construct(
        private TokenStorageInterface $tokens,
        private UrlGeneratorInterface $urls,
    ) {
    }

    public function __invoke(RequestEvent $event): void
    {
        if (!$event->isMainRequest()) {
            return;
        }
        $user = $this->tokens->getToken()?->getUser();
        if (!$user instanceof AuthenticatedAccount) {
            return;
        }
        $request = $event->getRequest();
        $session = $request->getSession();
        $now = time();
        $started = $session->get('_keystead_signed_in_at');
        $seen = $session->get('_keystead_last_seen');
        if (!\is_int($started)) {
            $session->set('_keystead_signed_in_at', $started = $now);
        }
        if ((\is_int($seen) && $now - $seen > self::IDLE_SECONDS) || $now - $started > self::ABSOLUTE_SECONDS) {
            $this->tokens->setToken(null);
            $session->invalidate();
            $event->setResponse(new RedirectResponse($this->urls->generate($user->isPlatformAdmin() ? 'platform_login' : 'login')));

            return;
        }
        $session->set('_keystead_last_seen', $now);

        $route = $request->attributes->get('_route');
        if ($user->needsSecondFactorSetup() && !\in_array($route, self::SETUP_ROUTES, true)) {
            $event->setResponse(new RedirectResponse($this->urls->generate($user->isPlatformAdmin() ? 'platform_account_second_factor' : 'account_second_factor')));
        }
    }
}
