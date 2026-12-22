<?php

declare(strict_types=1);

namespace Keystead\Identity\Http;

use Doctrine\DBAL\LockMode;
use Doctrine\ORM\EntityManagerInterface;
use Keystead\Audit\Actor;
use Keystead\Audit\ActorType;
use Keystead\Audit\AuditTrail;
use Keystead\Identity\Account\Account;
use Keystead\Identity\Account\PlatformAdmin;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Password\PasswordHasher;
use Keystead\Identity\Password\PasswordPolicy;
use Keystead\Identity\Password\PasswordRules;
use Keystead\Identity\Security\AuthenticatedAccount;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tenancy\TenantRepository;
use Psr\Clock\ClockInterface;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Bundle\SecurityBundle\Security;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\EventListener\AbstractSessionListener;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Http\Attribute\IsGranted;

/**
 * A local user changes their own password: the current password is
 * required (rate-limited, failures audited), the new one follows the
 * tenant's policy. All sessions of the account end, this one included;
 * the user signs in again with the new password.
 */
final class PasswordController extends AbstractController
{
    private const int MAX_INPUT_BYTES = 1024;

    public function __construct(
        private readonly EntityManagerInterface $entityManager,
        private readonly TenantRepository $tenants,
        private readonly TenantContext $context,
        private readonly PasswordHasher $passwords,
        private readonly AuditTrail $trail,
        private readonly ClockInterface $clock,
        private readonly Security $security,
        #[Autowire(service: 'limiter.keystead_login')]
        private readonly RateLimiterFactoryInterface $limiter,
        private readonly PasswordRules $rules,
    ) {
    }

    #[Route('/account/password', name: 'account_password', methods: ['GET', 'POST'])]
    #[IsGranted('ROLE_TENANT_USER')]
    public function change(Request $request): Response
    {
        $account = $this->getUser();
        if (!$account instanceof AuthenticatedAccount || $account->isPlatformAdmin()) {
            throw $this->createAccessDeniedException();
        }
        $user = $this->entityManager->find(TenantUser::class, $account->accountId);
        $tenant = $this->tenants->find($this->context->current());
        if (!$user instanceof TenantUser || null === $tenant) {
            throw $this->createAccessDeniedException();
        }

        return $this->handle($request, $account, $user, $tenant, $user->isLocal());
    }

    /**
     * Platform administrators change their own password (ASVS 6.2.2).
     */
    #[Route('/platform/account/password', name: 'platform_account_password', methods: ['GET', 'POST'])]
    #[IsGranted('ROLE_PLATFORM_ADMIN')]
    public function platformChange(Request $request): Response
    {
        $account = $this->getUser();
        $admin = $account instanceof AuthenticatedAccount && $account->isPlatformAdmin() ? $this->entityManager->find(PlatformAdmin::class, $account->accountId) : null;
        if (!$account instanceof AuthenticatedAccount || !$admin instanceof PlatformAdmin) {
            throw $this->createAccessDeniedException();
        }

        return $this->handle($request, $account, $admin, null, true);
    }

    private function handle(Request $request, AuthenticatedAccount $account, Account $user, ?Tenant $tenant, bool $local): Response
    {
        $platform = null === $tenant;
        $minLength = null === $tenant ? PasswordPolicy::MIN_LENGTH : $tenant->signInPolicy()->minPasswordLength;
        $error = null;
        $status = Response::HTTP_OK;

        if ($local && $request->isMethod('POST')) {
            $current = self::input($request, 'current_password');
            $new = self::input($request, 'new_password');
            $repeat = self::input($request, 'new_password_repeat');
            $actor = Actor::of($platform ? ActorType::PlatformAdmin : ActorType::User, $user->id(), $account->label);
            try {
                if (!$this->isCsrfTokenValid('account_password', self::input($request, '_csrf_token'))) {
                    $error = 'password.error.expired';
                } elseif (!$this->limiter->create('password-change|'.$user->id())->consume()->isAccepted()) {
                    $error = 'login.error.throttled';
                } elseif (!$this->passwords->verify($user->passwordHash(), $current)) {
                    $this->record($platform, 'password.change_failed', $actor, $user);
                    $error = 'password.error.current';
                } elseif (!hash_equals($new, $repeat)) {
                    $error = 'password.error.repeat';
                } elseif (hash_equals($current, $new)) {
                    $error = 'password.error.same';
                } elseif (null !== ($problem = $this->rules->problem($new, $user->username(), $tenant))) {
                    $error = 'password.error.'.$problem;
                } else {
                    $hash = $this->passwords->hash($new);
                    $this->entityManager->wrapInTransaction(function () use ($user, $hash, $actor, $platform): void {
                        $this->entityManager->refresh($user, LockMode::PESSIMISTIC_WRITE);
                        $user->changePassword($hash, $this->clock->now());
                        $this->entityManager->flush();
                        $this->record($platform, 'password.changed', $actor, $user);
                    });
                    // The new security stamp ends every session; end this one cleanly.
                    $this->security->logout(false);
                    $this->addFlash('success', 'password.changed');

                    return $this->redirectToRoute($platform ? 'platform_login' : 'login', status: Response::HTTP_SEE_OTHER);
                }
            } finally {
                sodium_memzero($current);
                sodium_memzero($new);
                sodium_memzero($repeat);
            }
            $status = Response::HTTP_UNPROCESSABLE_ENTITY;
        }

        $response = $this->render('account/password.html.twig', [
            'local' => $local,
            'error' => $error,
            'min_length' => max(PasswordPolicy::MIN_LENGTH, $minLength),
            'area' => $platform ? 'platform' : 'tenant',
        ], new Response(status: $status));
        $response->headers->set('Cache-Control', 'no-store, private');
        $response->headers->set(AbstractSessionListener::NO_AUTO_CACHE_CONTROL_HEADER, 'true');

        return $response;
    }

    private function record(bool $platform, string $action, Actor $actor, Account $user): void
    {
        if ($platform) {
            $this->trail->recordPlatformEvent('platform_admin.'.$action, $actor, [], 'platform_admin', $user->id());
        } else {
            $this->trail->recordTenantEvent($action, $actor, [], 'user', $user->id());
        }
    }

    private static function input(Request $request, string $name): string
    {
        $value = $request->request->get($name, '');

        return \is_string($value) ? substr($value, 0, self::MAX_INPUT_BYTES) : '';
    }
}
