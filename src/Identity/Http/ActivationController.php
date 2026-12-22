<?php

declare(strict_types=1);

namespace Keystead\Identity\Http;

use Doctrine\DBAL\LockMode;
use Doctrine\ORM\EntityManagerInterface;
use Keystead\Audit\Actor;
use Keystead\Audit\ActorType;
use Keystead\Audit\AuditTrail;
use Keystead\Identity\Account\Account;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Password\PasswordHasher;
use Keystead\Identity\Password\PasswordRules;
use Keystead\Identity\Security\LocalSignIn;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tenancy\Login\InvalidLoginName;
use Keystead\Tenancy\Login\LoginName;
use Keystead\Tenancy\Login\TenantResolver;
use Psr\Clock\ClockInterface;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\EventListener\AbstractSessionListener;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;
use Symfony\Component\Routing\Attribute\Route;

/**
 * Activating a local account: its owner chooses a password with the
 * one-time code a tenant administrator handed over (new account or
 * password reset, ADR 0023).
 *
 * - Rate-limited like the sign-in (per login name and address, per address)
 *   and per account and address (10 a day). Not per account alone: anyone
 *   who knows a pending name could otherwise use up its owner's attempts;
 *   with 140-bit codes, guessing from many addresses stays hopeless.
 * - Unknown tenant, unknown account, an account not waiting for activation
 *   and a wrong or expired code all give the same answer. Password rules
 *   are checked only after the code was accepted, so they reveal nothing.
 * - Failed codes for known accounts are audited; success too.
 */
final class ActivationController extends AbstractController
{
    private const int MAX_INPUT_BYTES = 1024;

    public function __construct(
        private readonly EntityManagerInterface $entityManager,
        private readonly TenantResolver $resolver,
        private readonly TenantContext $context,
        private readonly PasswordHasher $passwords,
        private readonly AuditTrail $trail,
        private readonly ClockInterface $clock,
        #[Autowire(service: 'limiter.keystead_login')]
        private readonly RateLimiterFactoryInterface $loginLimiter,
        #[Autowire(service: 'limiter.keystead_login_address')]
        private readonly RateLimiterFactoryInterface $addressLimiter,
        #[Autowire(service: 'limiter.keystead_activation')]
        private readonly RateLimiterFactoryInterface $accountLimiter,
        private readonly PasswordRules $rules,
    ) {
    }

    #[Route('/activate', name: 'activate', methods: ['GET', 'POST'])]
    public function activate(Request $request): Response
    {
        if (null !== $this->getUser()) {
            return $this->redirectToRoute('home');
        }
        $login = self::input($request, 'login');
        $error = null;
        $status = Response::HTTP_OK;

        if ($request->isMethod('POST')) {
            $error = $this->attempt($request, $login);
            if (null === $error) {
                $this->addFlash('success', 'activate.done');

                return $this->redirectToRoute('login', status: Response::HTTP_SEE_OTHER);
            }
            $status = Response::HTTP_UNPROCESSABLE_ENTITY;
        }

        $response = $this->render('security/activate.html.twig', ['error' => $error, 'login' => mb_substr($login, 0, 300)], new Response(status: $status));
        $response->headers->set('Cache-Control', 'no-store, private');
        $response->headers->set(AbstractSessionListener::NO_AUTO_CACHE_CONTROL_HEADER, 'true');

        return $response;
    }

    /**
     * @return ?string the error message key, or null on success
     */
    private function attempt(Request $request, string $login): ?string
    {
        if (!$this->isCsrfTokenValid('activate', self::input($request, '_csrf_token'))) {
            return 'activate.error.expired';
        }
        $address = (string) $request->getClientIp();
        $account = self::accountKey($login);
        $perLogin = $this->loginLimiter->create('activate|'.$address.'|'.$account)->consume();
        $perAddress = $this->addressLimiter->create($address)->consume();
        $perAccount = $this->accountLimiter->create($address.'|'.$account)->consume();
        if (!$perLogin->isAccepted() || !$perAddress->isAccepted() || !$perAccount->isAccepted()) {
            return 'login.error.throttled';
        }

        $code = self::input($request, 'code');
        $password = self::input($request, 'password');
        $repeat = self::input($request, 'password_repeat');
        try {
            [$tenant, $user] = $this->find($login);
            $now = $this->clock->now();
            if (null === $tenant || null === $user || !$user->isActive() || !$user->isActivationPending()
                || !LocalSignIn::allows($tenant->signInPolicy(), $user)) {
                return 'activate.error.failed';
            }
            if (!$user->checkSetupCode($code, $now)) {
                $this->trail->recordTenantEvent('account.activation_failed', self::actor($tenant, $user), ['username' => $user->username(), 'address' => $request->getClientIp()], 'user', $user->id());

                return 'activate.error.failed';
            }
            if (!hash_equals($password, $repeat)) {
                return 'activate.error.repeat';
            }
            $problem = $this->rules->problem($password, $user->username(), $tenant);
            if (null !== $problem) {
                return 'activate.error.'.$problem;
            }

            $hash = $this->passwords->hash($password);
            $address = $request->getClientIp();
            $done = $this->entityManager->wrapInTransaction(function () use ($user, $tenant, $code, $hash, $now, $address): bool {
                // Again under a lock: the code works once, and an account
                // disabled in the meantime is not activated.
                $this->entityManager->refresh($user, LockMode::PESSIMISTIC_WRITE);
                // Read again: selecting the tenant cleared the entity manager.
                $current = $this->entityManager->find(Tenant::class, $tenant->id()->value);
                if (null !== $current) {
                    $this->entityManager->refresh($current);
                }
                if (null === $current || !$user->isActive() || !$user->isActivationPending() || !$user->checkSetupCode($code, $now)
                    || !LocalSignIn::allows($current->signInPolicy(), $user)) {
                    return false;
                }
                $user->activate($hash, $now);
                $this->entityManager->flush();
                // The code came from an administrator (see account.created or
                // account.password_reset before it); the address helps to tell
                // the owner from someone else using it.
                $this->trail->recordTenantEvent('account.activated', self::actor($tenant, $user), ['username' => $user->username(), 'via' => 'activation_code', 'address' => $address], 'user', $user->id());

                return true;
            });

            return $done ? null : 'activate.error.failed';
        } finally {
            sodium_memzero($password);
            sodium_memzero($repeat);
            $this->context->clear();
        }
    }

    /**
     * @return array{?Tenant, ?TenantUser}
     */
    private function find(string $login): array
    {
        try {
            $name = LoginName::parse($login);
        } catch (InvalidLoginName) {
            return [null, null];
        }
        $tenant = $this->resolver->resolve($name);
        if (null === $tenant) {
            return [null, null];
        }
        $this->context->enter($tenant->id());
        $user = $this->entityManager->getRepository(TenantUser::class)->findOneBy(['usernameCanonical' => Account::canonical($name->username)]);

        return [$tenant, $user];
    }

    /**
     * The account a login name points to, in the form the sign-in compares
     * (prefix and user name, case and Unicode form ignored), so variants of
     * the same name share one limit.
     */
    private static function accountKey(string $login): string
    {
        try {
            $name = LoginName::parse($login);
            $key = mb_strtolower($name->prefix->value).'\\'.Account::canonical($name->username);
        } catch (InvalidLoginName) {
            $key = Account::canonical(trim($login));
        }

        return hash('sha256', $key);
    }

    private static function actor(Tenant $tenant, TenantUser $user): Actor
    {
        return Actor::of(ActorType::User, $user->id(), $tenant->prefix()->value.'\\'.$user->username());
    }

    private static function input(Request $request, string $name): string
    {
        $value = $request->request->get($name, '');

        return \is_string($value) ? substr($value, 0, self::MAX_INPUT_BYTES) : '';
    }
}
