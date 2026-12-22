<?php

declare(strict_types=1);

namespace Keystead\Admin\Http;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Audit\Actor;
use Keystead\Audit\ActorType;
use Keystead\Identity\Account\TenantRole;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Security\AuthenticatedAccount;
use Keystead\Identity\Security\StepUp;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tenancy\TenantRepository;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\EventListener\AbstractSessionListener;

/**
 * Shared helpers of the tenant administration pages: the signed-in tenant
 * administrator, the tenant, CSRF plus second-factor confirmation
 * (StepUp) and no-store responses.
 */
abstract class TenantAdminHttp extends AbstractController
{
    public function __construct(
        protected readonly EntityManagerInterface $entityManager,
        protected readonly TenantRepository $tenants,
        protected readonly TenantContext $context,
        protected readonly StepUp $stepUp,
    ) {
    }

    /**
     * @return array{AuthenticatedAccount, TenantUser}
     */
    protected function administrator(): array
    {
        $account = $this->getUser();
        if (!$account instanceof AuthenticatedAccount || $account->isPlatformAdmin()) {
            throw $this->createAccessDeniedException();
        }
        $admin = $this->entityManager->find(TenantUser::class, $account->accountId);
        if (!$admin instanceof TenantUser || !$admin->isActive() || TenantRole::TenantAdmin !== $admin->role()) {
            throw $this->createAccessDeniedException();
        }

        return [$account, $admin];
    }

    protected function tenant(): Tenant
    {
        return $this->tenants->find($this->context->current()) ?? throw $this->createAccessDeniedException();
    }

    protected static function actor(AuthenticatedAccount $account): Actor
    {
        return Actor::of(ActorType::User, $account->accountId, $account->label);
    }

    /**
     * CSRF first, then the second-factor confirmation; null when both pass,
     * otherwise the translation key of the error. $fresh: a code is needed
     * even within the confirmation window.
     */
    protected function precheck(Request $request, AuthenticatedAccount $account, TenantUser $admin, string $csrfId, string $purpose, bool $fresh = false): ?string
    {
        $token = $request->request->get('_csrf_token');
        if (!$this->isCsrfTokenValid($csrfId, \is_string($token) ? $token : null)) {
            return 'settings.users.error.expired';
        }
        $code = $request->request->get('code');
        $confirmed = $this->stepUp->confirm($admin, \is_string($code) ? $code : '', self::actor($account), $purpose, $request->getSession(), $fresh);

        return 'ok' === $confirmed ? null : 'settings.sign_in.error.code_'.$confirmed;
    }

    protected function stepUpNeeded(Request $request, AuthenticatedAccount $account): bool
    {
        return !$this->stepUp->isRecent($request->getSession(), $account->accountId);
    }

    protected function noStore(Response $response): Response
    {
        $response->headers->set('Cache-Control', 'no-store, private');
        $response->headers->set(AbstractSessionListener::NO_AUTO_CACHE_CONTROL_HEADER, 'true');

        return $response;
    }

    /**
     * @param array<string, mixed> $parameters
     */
    protected function page(string $template, array $parameters, int $status = Response::HTTP_OK): Response
    {
        return $this->noStore($this->render($template, $parameters, new Response(status: $status)));
    }
}
