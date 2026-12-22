<?php

declare(strict_types=1);

namespace Keystead\Identity\Http;

use Keystead\Identity\Security\PlatformLoginAuthenticator;
use Keystead\Identity\Security\TenantLoginAuthenticator;
use Keystead\Identity\Security\TwoStepLoginAuthenticator;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpFoundation\Session\FlashBagAwareSessionInterface;
use Symfony\Component\HttpKernel\EventListener\AbstractSessionListener;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Http\SecurityRequestAttributes;

/**
 * Sign-in pages. The POST requests are handled by the authenticators; these
 * actions only render the forms.
 */
final class LoginController extends AbstractController
{
    public function __construct(
        private readonly TenantLoginAuthenticator $tenantAuthenticator,
        private readonly PlatformLoginAuthenticator $platformAuthenticator,
    ) {
    }

    #[Route('/login', name: 'login', methods: ['GET', 'POST'])]
    public function login(Request $request): Response
    {
        return $this->loginForm($request, 'tenant');
    }

    #[Route('/login/code', name: 'login_second_factor', methods: ['GET', 'POST'])]
    public function secondFactor(Request $request): Response
    {
        return $this->codeForm($request, $this->tenantAuthenticator, 'tenant');
    }

    #[Route('/platform/login', name: 'platform_login', methods: ['GET', 'POST'])]
    public function platformLogin(Request $request): Response
    {
        return $this->loginForm($request, 'platform');
    }

    #[Route('/platform/login/code', name: 'platform_login_second_factor', methods: ['GET', 'POST'])]
    public function platformSecondFactor(Request $request): Response
    {
        return $this->codeForm($request, $this->platformAuthenticator, 'platform');
    }

    #[Route('/logout', name: 'logout', methods: ['POST'])]
    #[Route('/platform/logout', name: 'platform_logout', methods: ['POST'])]
    public function logout(): never
    {
        throw new \LogicException('Handled by the firewall.');
    }

    private function loginForm(Request $request, string $area): Response
    {
        $session = $request->getSession();
        $lastUsername = $session->get(SecurityRequestAttributes::LAST_USERNAME);

        return $this->noStore($this->render('security/login.html.twig', [
            'area' => $area,
            'error' => self::error($request),
            'last_username' => \is_string($lastUsername) ? $lastUsername : '',
        ]));
    }

    private function codeForm(Request $request, TwoStepLoginAuthenticator $authenticator, string $area): Response
    {
        if (!$authenticator->hasPendingSecondFactor($request->getSession())) {
            return $this->redirectToRoute('platform' === $area ? 'platform_login' : 'login');
        }

        return $this->noStore($this->render('security/second_factor.html.twig', [
            'area' => $area,
            'error' => self::error($request),
            'passkey_options' => $authenticator instanceof TenantLoginAuthenticator ? $authenticator->passkeyOptions($request) : null,
            'passkey_only' => TwoStepLoginAuthenticator::PASSKEY_ONLY === $authenticator->pendingMethod($request->getSession()),
        ]));
    }

    private static function error(Request $request): ?string
    {
        $session = $request->getSession();
        if (!$session instanceof FlashBagAwareSessionInterface) {
            return null;
        }
        $errors = $session->getFlashBag()->get('login_error');
        $first = $errors[0] ?? null;

        return \is_string($first) ? $first : null;
    }

    private function noStore(Response $response): Response
    {
        $response->headers->set('Cache-Control', 'no-store, private');
        // Keep it: the session listener would otherwise replace it.
        $response->headers->set(AbstractSessionListener::NO_AUTO_CACHE_CONTROL_HEADER, 'true');

        return $response;
    }
}
