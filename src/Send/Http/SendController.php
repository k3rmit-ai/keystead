<?php

declare(strict_types=1);

namespace Keystead\Send\Http;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Audit\Actor;
use Keystead\Audit\ActorType;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Security\AuthenticatedAccount;
use Keystead\Send\Domain\SecureSend;
use Keystead\Send\SecureSends;
use Keystead\Send\SendRefused;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tenancy\TenantRepository;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\EventListener\AbstractSessionListener;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Http\Attribute\IsGranted;

/**
 * The sender's side of Secure Send (ADR 0038): the browser encrypts the
 * text (send_create controller) and posts only ciphertext, salt and the
 * access value; the link with its key is put together in the browser.
 */
#[IsGranted('ROLE_TENANT_USER')]
final class SendController extends AbstractController
{
    /** Expiry choices in hours, filtered by the tenant's longest expiry. */
    public const array EXPIRY_HOURS = [1, 24, 72, 168];

    public function __construct(
        private readonly EntityManagerInterface $entityManager,
        private readonly TenantRepository $tenants,
        private readonly TenantContext $context,
        private readonly SecureSends $sends,
        #[Autowire(service: 'limiter.keystead_send_create')]
        private readonly RateLimiterFactoryInterface $createLimiter,
    ) {
    }

    #[Route('/vault/sends', name: 'send_index', methods: ['GET'])]
    public function index(): Response
    {
        [, $user] = $this->sender();

        return $this->noStore($this->render('send/index.html.twig', [
            'enabled' => $this->tenant()->secureSendEnabled(),
            'sends' => $this->sends->of($user),
        ]));
    }

    #[Route('/vault/sends/new', name: 'send_new', methods: ['GET'])]
    public function new(): Response
    {
        $this->sender();
        $tenant = $this->tenant();
        if (!$tenant->secureSendEnabled()) {
            return $this->redirectToRoute('send_index');
        }

        return $this->noStore($this->render('send/new.html.twig', [
            'expiry_hours' => array_values(array_filter(self::EXPIRY_HOURS, static fn (int $h): bool => $h <= $tenant->secureSendMaxDays() * 24)),
            'max_views' => SecureSend::MAX_VIEWS,
            'prefix' => $tenant->prefix()->value,
        ]));
    }

    #[Route('/vault/sends', name: 'send_create', methods: ['POST'])]
    public function create(Request $request): JsonResponse
    {
        [$account, $user] = $this->sender();
        $token = $request->request->get('_csrf_token');
        if (!$this->isCsrfTokenValid('send_create', \is_string($token) ? $token : null)) {
            return new JsonResponse(['error' => 'send.error.expired'], Response::HTTP_UNPROCESSABLE_ENTITY);
        }
        if (!$this->createLimiter->create($user->id())->consume()->isAccepted()) {
            return new JsonResponse(['error' => 'send.error.rate_limited'], Response::HTTP_TOO_MANY_REQUESTS);
        }
        $field = static function (string $name) use ($request): string {
            $value = $request->request->get($name, '');

            return \is_string($value) ? $value : '';
        };
        $tenant = $this->tenant();
        try {
            $send = $this->sends->create(
                $tenant,
                $user,
                $field('label'),
                $field('salt'),
                $field('access'),
                $field('payload'),
                '1' === $field('password_protected'),
                (int) $field('max_views'),
                (int) $field('hours'),
                Actor::of(ActorType::User, $account->accountId, $account->label),
            );
        } catch (SendRefused $e) {
            return new JsonResponse(['error' => 'send.error.'.$e->reason], Response::HTTP_UNPROCESSABLE_ENTITY);
        }

        return new JsonResponse([
            'path' => $this->generateUrl('send_public', ['prefix' => $tenant->prefix()->value, 'id' => $send->id()]),
            'expires_at' => $send->expiresAt()->format(\DATE_ATOM),
        ], Response::HTTP_CREATED, ['Cache-Control' => 'no-store']);
    }

    #[Route('/vault/sends/{id}/revoke', name: 'send_revoke', methods: ['POST'])]
    public function revoke(string $id, Request $request): Response
    {
        [$account, $user] = $this->sender();
        $token = $request->request->get('_csrf_token');
        $send = $this->entityManager->find(SecureSend::class, $id);
        if ($this->isCsrfTokenValid('send_revoke', \is_string($token) ? $token : null)
            && $send instanceof SecureSend && $send->sender()->id() === $user->id()) {
            $this->sends->revoke($send, Actor::of(ActorType::User, $account->accountId, $account->label));
            $this->addFlash('success', 'send.revoked');
        }

        return $this->redirectToRoute('send_index', status: Response::HTTP_SEE_OTHER);
    }

    /**
     * @return array{AuthenticatedAccount, TenantUser}
     */
    private function sender(): array
    {
        $account = $this->getUser();
        if (!$account instanceof AuthenticatedAccount || $account->isPlatformAdmin()) {
            throw $this->createAccessDeniedException();
        }
        $user = $this->entityManager->find(TenantUser::class, $account->accountId);
        if (!$user instanceof TenantUser || !$user->isActive()) {
            throw $this->createAccessDeniedException();
        }

        return [$account, $user];
    }

    private function tenant(): Tenant
    {
        return $this->tenants->find($this->context->current()) ?? throw $this->createAccessDeniedException();
    }

    private function noStore(Response $response): Response
    {
        $response->headers->set('Cache-Control', 'no-store, private');
        $response->headers->set(AbstractSessionListener::NO_AUTO_CACHE_CONTROL_HEADER, 'true');

        return $response;
    }
}
