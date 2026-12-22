<?php

declare(strict_types=1);

namespace Keystead\Admin\Http;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Audit\Actor;
use Keystead\Audit\ActorType;
use Keystead\Identity\Account\AccountStatus;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Security\AuthenticatedAccount;
use Keystead\Identity\Security\SignInPolicyRefused;
use Keystead\Identity\Security\SignInSettings;
use Keystead\Identity\Security\StepUp;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\SignInPolicy;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tenancy\TenantRepository;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\EventListener\AbstractSessionListener;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Http\Attribute\IsGranted;

/**
 * Tenant administrators see how their tenant signs in and change the
 * settings that are theirs to change: extra local accounts next to a
 * directory, a second factor for everyone and the minimum password length.
 *
 * Changes need a fresh TOTP code (StepUp, valid five minutes): allowing extra local
 * accounts or dropping the second-factor requirement weakens sign-in, and a
 * taken-over session alone must not be able to do that.
 *
 * The sign-in source and emergency access are changed only on the server's
 * command line (keystead:tenant:sign-in, keystead:account:emergency).
 */
final class SignInSettingsController extends AbstractController
{
    public function __construct(
        private readonly EntityManagerInterface $entityManager,
        private readonly TenantRepository $tenants,
        private readonly TenantContext $context,
        private readonly SignInSettings $settings,
        private readonly StepUp $stepUp,
    ) {
    }

    #[Route('/settings/sign-in', name: 'settings_sign_in', methods: ['GET', 'POST'])]
    #[IsGranted('ROLE_TENANT_ADMIN')]
    public function edit(Request $request): Response
    {
        $account = $this->getUser();
        if (!$account instanceof AuthenticatedAccount || $account->isPlatformAdmin()) {
            throw $this->createAccessDeniedException();
        }
        $tenant = $this->tenants->find($this->context->current());
        if (!$tenant instanceof Tenant) {
            throw $this->createAccessDeniedException();
        }

        $policy = $tenant->signInPolicy();
        $error = null;
        $status = Response::HTTP_OK;
        if ($request->isMethod('POST')) {
            $token = $request->request->get('_csrf_token');
            $length = $request->request->get('min_password_length');
            if (!$this->isCsrfTokenValid('settings_sign_in', \is_string($token) ? $token : null)) {
                $error = 'settings.sign_in.error.expired';
            } elseif (!\is_string($length) || 1 !== preg_match('/^[0-9]{1,3}$/', $length)
                || (int) $length < SignInPolicy::MIN_PASSWORD_LENGTH || (int) $length > SignInPolicy::MAX_PASSWORD_LENGTH) {
                $error = 'settings.sign_in.error.length';
            } else {
                $extra = '1' === $request->request->get('extra_local_accounts');
                $secondFactor = '1' === $request->request->get('require_second_factor');
                $passkeys = '1' === $request->request->get('passkey_sign_in');
                $actor = Actor::of(ActorType::User, $account->accountId, $account->label);
                $code = $request->request->get('code');
                $user = $this->entityManager->find(TenantUser::class, $account->accountId);
                $confirmed = $user instanceof TenantUser
                    ? $this->stepUp->confirm($user, \is_string($code) ? $code : '', $actor, 'sign_in_settings', $request->getSession())
                    : 'invalid';
                if ('ok' !== $confirmed) {
                    $error = 'settings.sign_in.error.code_'.$confirmed;
                } else {
                    try {
                        $changed = $this->settings->change(
                            $tenant,
                            static fn (SignInPolicy $current): SignInPolicy => $current->with(extraLocalAccounts: $extra, requireSecondFactor: $secondFactor, minPasswordLength: (int) $length, passkeySignIn: $passkeys),
                            $actor,
                        );
                        $this->addFlash('success', $changed ? 'settings.sign_in.saved' : 'settings.sign_in.unchanged');

                        return $this->redirectToRoute('settings_sign_in', status: Response::HTTP_SEE_OTHER);
                    } catch (SignInPolicyRefused $e) {
                        $error = 'settings.sign_in.error.'.$e->reason;
                    }
                }
            }
            $status = Response::HTTP_UNPROCESSABLE_ENTITY;
        }

        $response = $this->render('settings/sign_in.html.twig', [
            'policy' => $policy,
            'prefix' => $tenant->prefix()->value,
            'emergency_admins' => $this->emergencyAdministrators(),
            'error' => $error,
            'step_up_needed' => !$this->stepUp->isRecent($request->getSession(), $account->accountId),
        ], new Response(status: $status));
        $response->headers->set('Cache-Control', 'no-store, private');
        $response->headers->set(AbstractSessionListener::NO_AUTO_CACHE_CONTROL_HEADER, 'true');

        return $response;
    }

    /**
     * @return list<TenantUser>
     */
    private function emergencyAdministrators(): array
    {
        /** @var list<TenantUser> */
        return $this->entityManager->getRepository(TenantUser::class)->findBy(['emergencyAccess' => true, 'status' => AccountStatus::Active], ['usernameCanonical' => 'ASC'], 50);
    }
}
