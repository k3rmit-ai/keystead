<?php

declare(strict_types=1);

namespace Keystead\Directory\Http;

use Keystead\Directory\Entra\EntraSignIn;
use Keystead\Tenancy\Domain\InvalidTenantPrefix;
use Keystead\Tenancy\Domain\TenantPrefix;
use Keystead\Tenancy\TenantRepository;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;
use Symfony\Component\Routing\Attribute\Route;

/**
 * "Sign in with Microsoft" (ADR 0026): sends the browser to the tenant's
 * Entra ID. The redirect back is handled by TenantLoginAuthenticator.
 */
final class EntraLoginController extends AbstractController
{
    public function __construct(
        private readonly TenantRepository $tenants,
        private readonly EntraSignIn $signIn,
        #[Autowire(service: 'limiter.keystead_external_sign_in')]
        private readonly RateLimiterFactoryInterface $limiter,
    ) {
    }

    #[Route('/login/entra', name: 'login_entra', methods: ['GET'])]
    public function start(Request $request): Response
    {
        if (null !== $this->getUser()) {
            return $this->redirectToRoute('home');
        }
        if (!$this->limiter->create((string) $request->getClientIp())->consume()->isAccepted()) {
            return $this->back($request, 'login.error.throttled');
        }
        $value = $request->query->get('tenant');
        $value = \is_string($value) ? trim($value) : '';
        try {
            $tenant = '' === $value ? null : $this->tenants->findByPrefix(TenantPrefix::fromString($value));
        } catch (InvalidTenantPrefix) {
            $tenant = null;
        }
        $url = null === $tenant ? null : $this->signIn->start($tenant, $request->getSession());

        return null === $url ? $this->back($request, 'login.entra_unavailable') : new RedirectResponse($url);
    }

    /**
     * The redirect back from Microsoft is handled by the firewall; this only
     * answers what reaches it anyway.
     */
    #[Route('/login/entra/callback', name: EntraSignIn::CALLBACK_ROUTE, methods: ['GET'])]
    public function callback(): Response
    {
        return $this->redirectToRoute('login');
    }

    private function back(Request $request, string $message): Response
    {
        $this->addFlash('login_error', $message);

        return $this->redirectToRoute('login');
    }
}
