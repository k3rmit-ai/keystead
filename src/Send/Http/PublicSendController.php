<?php

declare(strict_types=1);

namespace Keystead\Send\Http;

use Keystead\Send\SecureSends;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\InvalidTenantPrefix;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tenancy\Domain\TenantPrefix;
use Keystead\Tenancy\TenantRepository;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\EventListener\AbstractSessionListener;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;
use Symfony\Component\Routing\Attribute\Route;

/**
 * The recipient's side of Secure Send (ADR 0038), without an account. The
 * page carries only the salt; the browser derives the access value from
 * the key in the URL fragment (and the password) and gets the ciphertext
 * for it with a POST, which counts a view. A link without its key, as a
 * link preview fetches it, cannot use up a view.
 */
final class PublicSendController extends AbstractController
{
    public function __construct(
        private readonly TenantRepository $tenants,
        private readonly TenantContext $context,
        private readonly SecureSends $sends,
        #[Autowire(service: 'limiter.keystead_send_open')]
        private readonly RateLimiterFactoryInterface $openLimiter,
    ) {
    }

    #[Route('/s/{prefix}/{id}', name: 'send_public', requirements: ['prefix' => '[A-Za-z0-9._-]{1,15}', 'id' => '[A-Za-z0-9_-]{22}'], methods: ['GET'])]
    public function show(string $prefix, string $id): Response
    {
        $tenant = $this->tenant($prefix);
        // runAs: a signed-in user of another tenant may open the link too.
        $send = null === $tenant ? null : $this->context->runAs($tenant->id(), fn () => $this->sends->find($id));

        return $this->private($this->render('send/public.html.twig', [
            'send' => $send,
        ], new Response(status: null === $send ? Response::HTTP_NOT_FOUND : Response::HTTP_OK)));
    }

    #[Route('/s/{prefix}/{id}', name: 'send_public_open', requirements: ['prefix' => '[A-Za-z0-9._-]{1,15}', 'id' => '[A-Za-z0-9_-]{22}'], methods: ['POST'])]
    public function open(string $prefix, string $id, Request $request): JsonResponse
    {
        if (!$this->openLimiter->create((string) $request->getClientIp())->consume()->isAccepted()) {
            return $this->json(['error' => 'rate_limited'], Response::HTTP_TOO_MANY_REQUESTS);
        }
        $access = $request->request->get('access', '');
        $tenant = $this->tenant($prefix);
        $payload = null === $tenant || !\is_string($access) || 43 !== \strlen($access)
            ? null
            : $this->context->runAs($tenant->id(), fn (): ?string => $this->sends->open($id, $access, $request->getClientIp()));
        $response = null === $payload
            ? $this->json(['error' => 'unavailable'], Response::HTTP_NOT_FOUND)
            : $this->json(['payload' => $payload]);
        $this->private($response);

        return $response;
    }

    /**
     * The tenant, if it is active and allows Secure Send.
     */
    private function tenant(string $prefix): ?Tenant
    {
        try {
            $tenant = $this->tenants->findByPrefix(TenantPrefix::fromString($prefix));
        } catch (InvalidTenantPrefix) {
            return null;
        }
        if (null === $tenant || !$tenant->isActive() || !$tenant->secureSendEnabled()) {
            return null;
        }

        return $tenant;
    }

    /**
     * @template T of Response
     *
     * @param T $response
     *
     * @return T
     */
    private function private(Response $response): Response
    {
        $response->headers->set('Cache-Control', 'no-store, private');
        $response->headers->set('X-Robots-Tag', 'noindex, nofollow');
        $response->headers->set(AbstractSessionListener::NO_AUTO_CACHE_CONTROL_HEADER, 'true');

        return $response;
    }
}
