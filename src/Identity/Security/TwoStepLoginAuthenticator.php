<?php

declare(strict_types=1);

namespace Keystead\Identity\Security;

use Doctrine\DBAL\LockMode;
use Doctrine\ORM\EntityManagerInterface;
use Keystead\Identity\Account\Account;
use Keystead\Identity\Account\AccountSecrets;
use Keystead\Identity\Account\SecondFactorClaims;
use Keystead\Identity\Password\PasswordHasher;
use Keystead\Identity\Totp\RecoveryCodes;
use Keystead\Identity\Totp\TotpVerifier;
use Psr\Clock\ClockInterface;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpFoundation\Session\FlashBagAwareSessionInterface;
use Symfony\Component\HttpFoundation\Session\SessionInterface;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;
use Symfony\Component\Routing\Generator\UrlGeneratorInterface;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Exception\AuthenticationException;
use Symfony\Component\Security\Csrf\CsrfToken;
use Symfony\Component\Security\Csrf\CsrfTokenManagerInterface;
use Symfony\Component\Security\Http\Authenticator\AbstractAuthenticator;
use Symfony\Component\Security\Http\Authenticator\Passport\Badge\CsrfTokenBadge;
use Symfony\Component\Security\Http\Authenticator\Passport\Badge\UserBadge;
use Symfony\Component\Security\Http\Authenticator\Passport\Passport;
use Symfony\Component\Security\Http\Authenticator\Passport\SelfValidatingPassport;
use Symfony\Component\Security\Http\EntryPoint\AuthenticationEntryPointInterface;
use Symfony\Component\Security\Http\SecurityRequestAttributes;

/**
 * Sign-in in two steps: password (or an external identity provider's
 * redirect back), then (if set up) a TOTP code or a recovery code.
 *
 * - Every attempt is rate-limited per login name and address and per address.
 * - Unknown tenants or users cost the same password-hashing time as a wrong
 *   password, and every failure shows the same message.
 * - Failures count towards the account lockout; codes count too.
 * - Between the steps only a short-lived marker in the (renewed) session
 *   remembers which account passed the password step.
 * - Successes and failures are audited.
 */
abstract class TwoStepLoginAuthenticator extends AbstractAuthenticator implements AuthenticationEntryPointInterface
{
    public const int SECOND_STEP_SECONDS = 300;
    public const int SECOND_STEP_ATTEMPTS = 5;
    /** The first step of a sign-in with a passkey alone (ADR 0037). */
    public const string PASSKEY_ONLY = 'passkey_only';
    private const int MAX_INPUT_BYTES = 1024;
    /** A WebAuthn assertion as JSON (signature, authenticator data, client data). */
    private const int MAX_PASSKEY_BYTES = 16384;

    private ?Account $authenticated = null;
    private string $method = 'password';

    public function __construct(
        protected readonly EntityManagerInterface $entityManager,
        protected readonly PasswordHasher $passwords,
        private readonly TotpVerifier $totp,
        private readonly AccountSecrets $secrets,
        protected readonly ClockInterface $clock,
        private readonly UrlGeneratorInterface $urls,
        private readonly RateLimiterFactoryInterface $loginLimiter,
        private readonly RateLimiterFactoryInterface $addressLimiter,
        private readonly CsrfTokenManagerInterface $csrf,
        private readonly SecondFactorClaims $claims,
    ) {
    }

    /** Route names: login, second_factor, home, setup, external (the provider's redirect back; '' when there is none). */
    abstract protected function route(string $name): string;

    /** Finds the account for a typed login name (and selects its tenant). */
    abstract protected function findAccount(string $login): ?Account;

    /**
     * @param array<string, mixed> $pending
     */
    abstract protected function loadPendingAccount(array $pending): ?Account;

    /**
     * @return array<string, mixed> what loadPendingAccount() needs
     */
    abstract protected function pendingData(Account $account): array;

    abstract protected function identifier(Account $account): string;

    /**
     * Checks the password of a known account; the default compares it with
     * the stored Keystead hash.
     */
    protected function checkPassword(Account $account, #[\SensitiveParameter] string $password): bool
    {
        return $this->passwords->verify($account->passwordHash(), $password);
    }

    /**
     * For a name without account: authenticates elsewhere (a directory) and
     * returns the account created or found for it, or null. The default
     * knows no other place.
     */
    protected function provisionAccount(string $login, #[\SensitiveParameter] string $password): ?Account
    {
        return null;
    }

    /**
     * Whether the account's password is a Keystead password (re-hashed on
     * sign-in when the hashing parameters change).
     */
    protected function hasKeysteadPassword(Account $account): bool
    {
        return true;
    }

    /**
     * Why the account may not sign in with its Keystead password at all
     * (for example its tenant signs in through a directory), or null.
     */
    protected function passwordSignInRefusal(Account $account): ?string
    {
        return null;
    }

    /**
     * Checks a passkey answer (JSON from navigator.credentials.get()) for
     * the second step; the default knows no passkeys.
     */
    protected function checkPasskey(Account $account, string $answer, Request $request): bool
    {
        return false;
    }

    /**
     * The account that may sign in with a passkey alone (ADR 0037), or null:
     * unknown, without passkeys, or its tenant does not allow it. The
     * default allows none.
     */
    protected function passkeySignInAccount(string $login): ?Account
    {
        return null;
    }

    /**
     * Why a pending passkey sign-in may not finish (the tenant switched it
     * off meanwhile), or null.
     */
    protected function passkeySignInRefusal(Account $account): ?string
    {
        return 'passkey_sign_in_disabled';
    }

    /**
     * The method the pending second step was started with, if any.
     */
    public function pendingMethod(SessionInterface $session): ?string
    {
        $pending = $session->get($this->pendingKey());

        return \is_array($pending) && \is_string($pending['method'] ?? null) ? $pending['method'] : null;
    }

    /**
     * Completes a sign-in at an external identity provider and returns the
     * account, or throws LoginFailed. The default knows no provider.
     *
     * @return array{Account, string} the account and the sign-in method for the audit log
     */
    protected function externalAccount(Request $request): array
    {
        throw new LoginFailed();
    }

    /**
     * Why the account may not finish an external sign-in here, or null.
     */
    protected function externalSignInRefusal(Account $account): ?string
    {
        return 'external_sign_in_disabled';
    }

    /**
     * @param array<string, scalar|null> $context
     */
    abstract protected function audit(string $action, ?Account $account, array $context = []): void;

    public function supports(Request $request): bool
    {
        $route = $request->attributes->get('_route');
        $external = $this->route('external');
        if ('' !== $external && $route === $external) {
            return $request->isMethod('GET');
        }
        if (!$request->isMethod('POST')) {
            return false;
        }

        return $route === $this->route('login') || $route === $this->route('second_factor');
    }

    public function authenticate(Request $request): Passport
    {
        $route = $request->attributes->get('_route');
        if ($route === $this->route('second_factor')) {
            return $this->secondStep($request);
        }

        return '' !== $this->route('external') && $route === $this->route('external')
            ? $this->externalStep($request)
            : $this->firstStep($request);
    }

    public function onAuthenticationSuccess(Request $request, TokenInterface $token, string $firewallName): ?Response
    {
        $account = $this->authenticated;
        if (null !== $account) {
            $this->entityManager->wrapInTransaction(function () use ($account): void {
                // Failures since the last success: the owner is told (ADR 0033).
                $failedBefore = $account->failedLogins();
                $account->registerSuccess($this->clock->now());
                $this->entityManager->flush();
                $this->audit('login.succeeded', $account, ['method' => $this->method] + (0 === $failedBefore ? [] : ['failed_before' => $failedBefore]));
            });
        }
        $request->getSession()->remove($this->pendingKey());

        $user = $token->getUser();
        if ($user instanceof AuthenticatedAccount && $user->needsSecondFactorSetup()) {
            return new RedirectResponse($this->urls->generate($this->route('setup')));
        }

        return new RedirectResponse($this->urls->generate($this->route('home')));
    }

    public function onAuthenticationFailure(Request $request, AuthenticationException $exception): ?Response
    {
        if ($exception instanceof SecondFactorRequired) {
            return new RedirectResponse($this->urls->generate($this->route('second_factor')));
        }
        // Only failures count against the address: a company behind one
        // address must not lock itself out by signing in (review 1.0, #8).
        $this->addressLimiter->create((string) $request->getClientIp())->consume();
        $session = $request->getSession();
        if ($session instanceof FlashBagAwareSessionInterface) {
            $session->getFlashBag()->set('login_error', [$exception->getMessageKey()]);
        }
        $back = $session->has($this->pendingKey()) ? 'second_factor' : 'login';

        return new RedirectResponse($this->urls->generate($this->route($back)));
    }

    public function start(Request $request, ?AuthenticationException $authException = null): Response
    {
        return new RedirectResponse($this->urls->generate($this->route('login')));
    }

    private function firstStep(Request $request): Passport
    {
        // CSRF before anything else: a forged request must not create a
        // pending second step or count towards a lockout.
        $this->checkCsrf($request, 'authenticate');
        $login = self::input($request, '_username');
        $password = self::input($request, '_password');
        $request->getSession()->set(SecurityRequestAttributes::LAST_USERNAME, mb_substr($login, 0, 300));
        $request->getSession()->remove($this->pendingKey());
        $this->throttle($request, Account::canonical(trim($login)));

        if ('1' === self::input($request, '_passkey_sign_in')) {
            $this->passkeyStep($request, $login);
        }

        $account = '' === $login ? null : $this->findAccount($login);
        if (null === $account) {
            $account = '' === $password ? null : $this->provisionAccount($login, $password);
            if (null === $account) {
                $this->passwords->verifyDummy($password);
                throw new LoginFailed();
            }
            $valid = true;
        } else {
            $valid = $this->checkPassword($account, $password);
        }

        $now = $this->clock->now();
        if ($account->isLocked($now)) {
            // Rejected without counting: attempts during a lock must not extend it.
            $this->reject($account, 'locked');
        }
        $refusal = $this->passwordSignInRefusal($account);
        if (null !== $refusal) {
            // Not counted either: the password is not the problem, and the
            // account cannot sign in here anyway. Same message as always.
            $this->reject($account, $refusal);
        }
        if (!$valid || !$account->isActive()) {
            $this->fail($account, $valid ? 'disabled' : 'password');
        }
        if ($this->hasKeysteadPassword($account) && $this->passwords->needsRehash($account->passwordHash())) {
            $account->upgradePasswordHash($this->passwords->hash($password));
            $this->entityManager->flush();
        }

        if ($account->hasSecondFactor()) {
            $this->requireSecondStep($request, $account, 'password');
        }

        return $this->passport($request, $account, 'password', 'authenticate');
    }

    /**
     * The identity provider's redirect back (no CSRF token: the provider's
     * state parameter, bound to this session, takes its place). Failures
     * are not counted towards the lockout: no password was involved. Not
     * throttled here: without a state started in this session (rate-limited
     * when started) nothing reaches the provider, and a stray request
     * changes nothing in the session.
     */
    private function externalStep(Request $request): Passport
    {
        [$account, $method] = $this->externalAccount($request);
        $request->getSession()->remove($this->pendingKey());
        if ($account->isLocked($this->clock->now())) {
            $this->reject($account, 'locked');
        }
        $refusal = $this->externalSignInRefusal($account);
        if (null !== $refusal) {
            $this->reject($account, $refusal);
        }
        if (!$account->isActive()) {
            $this->reject($account, 'disabled');
        }
        if ($account->hasSecondFactor()) {
            $this->requireSecondStep($request, $account, $method);
        }

        return $this->passport($request, $account, $method, null);
    }

    /**
     * Sign-in with a passkey alone (ADR 0037). Every name gets the same
     * answer: the passkey page, for unknown names and accounts that may not
     * sign in this way with decoy credentials, so nothing tells them apart.
     *
     * @return never
     */
    private function passkeyStep(Request $request, string $login): void
    {
        $account = '' === trim($login) ? null : $this->passkeySignInAccount($login);
        if (null !== $account && $account->isActive() && !$account->isLocked($this->clock->now())) {
            $this->requireSecondStep($request, $account, self::PASSKEY_ONLY);
        }
        $session = $request->getSession();
        $session->migrate(true);
        $session->set($this->pendingKey(), ['issued' => $this->clock->now()->getTimestamp(), 'attempts' => 0, 'method' => self::PASSKEY_ONLY, 'decoy' => mb_substr(trim($login), 0, 300)]);

        throw new SecondFactorRequired();
    }

    /**
     * @return never
     */
    private function requireSecondStep(Request $request, Account $account, string $method): void
    {
        $session = $request->getSession();
        $session->migrate(true);
        $session->set($this->pendingKey(), ['issued' => $this->clock->now()->getTimestamp(), 'attempts' => 0, 'method' => $method] + $this->pendingData($account));

        throw new SecondFactorRequired();
    }

    private function secondStep(Request $request): Passport
    {
        $this->checkCsrf($request, 'login_second_factor');
        $session = $request->getSession();
        $stored = $session->get($this->pendingKey());
        $now = $this->clock->now();
        $pending = [];
        foreach (\is_array($stored) ? $stored : [] as $key => $value) {
            $pending[(string) $key] = $value;
        }
        $issued = $pending['issued'] ?? null;
        $attempts = $pending['attempts'] ?? null;
        if (!\is_int($issued) || !\is_int($attempts) || $now->getTimestamp() - $issued > self::SECOND_STEP_SECONDS) {
            $session->remove($this->pendingKey());
            throw new LoginFailed('login.error.expired');
        }
        if (\is_string($pending['decoy'] ?? null)) {
            // No account behind it: fails like a wrong passkey.
            $this->throttle($request, 'decoy:'.Account::canonical($pending['decoy']));
            $pending['attempts'] = $attempts + 1;
            if ($attempts + 1 >= self::SECOND_STEP_ATTEMPTS) {
                $session->remove($this->pendingKey());
            } else {
                $session->set($this->pendingKey(), $pending);
            }
            throw new LoginFailed();
        }
        $account = $this->loadPendingAccount($pending);
        if (null === $account) {
            $session->remove($this->pendingKey());
            throw new LoginFailed('login.error.expired');
        }
        $this->throttle($request, 'account:'.$account->id());
        $firstMethod = \is_string($pending['method'] ?? null) ? $pending['method'] : 'password';

        if ($account->isLocked($now)) {
            $this->reject($account, 'locked');
        }
        $refusal = match ($firstMethod) {
            'password' => $this->passwordSignInRefusal($account),
            self::PASSKEY_ONLY => $this->passkeySignInRefusal($account),
            default => $this->externalSignInRefusal($account),
        };
        if (null !== $refusal) {
            $session->remove($this->pendingKey());
            $this->reject($account, $refusal);
        }
        $code = self::input($request, '_code');
        $passkey = $request->request->get('_passkey', '');
        $passkey = \is_string($passkey) ? substr($passkey, 0, self::MAX_PASSKEY_BYTES) : '';
        $method = 'totp';
        $ok = false;
        if ($account->isActive()) {
            // Claimed atomically in the database: a code works only once,
            // even for concurrent requests.
            if (self::PASSKEY_ONLY === $firstMethod) {
                // Only the passkey (with user verification) counts here.
                $method = 'passkey';
                $ok = '' !== $passkey && $this->checkPasskey($account, $passkey, $request);
            } elseif ('' !== $passkey) {
                $method = 'passkey';
                $ok = $this->checkPasskey($account, $passkey, $request);
            } elseif (RecoveryCodes::looksLikeRecoveryCode($code)) {
                $method = 'recovery_code';
                $ok = $this->claims->claimRecoveryCode($account, RecoveryCodes::hash($account->id(), $code));
            } else {
                $secret = $this->secrets->totpSecret($account);
                $step = null === $secret ? null : $this->totp->matchingStep($secret, $code);
                $ok = null !== $step && $this->claims->claimTotpStep($account, $step);
            }
        }

        if (!$ok) {
            $pending['attempts'] = $attempts + 1;
            if ($attempts + 1 >= self::SECOND_STEP_ATTEMPTS) {
                $session->remove($this->pendingKey());
            } else {
                $session->set($this->pendingKey(), $pending);
            }
            $this->fail($account, 'second_factor');
        }

        if ('recovery_code' === $method) {
            $this->audit('recovery_code.used', $account, ['remaining' => $account->remainingRecoveryCodes()]);
        }

        return $this->passport($request, $account, self::PASSKEY_ONLY === $firstMethod ? $method : $firstMethod.'+'.$method, 'login_second_factor');
    }

    /**
     * @return never
     */
    private function fail(Account $account, string $reason): void
    {
        $locked = false;
        $this->entityManager->wrapInTransaction(function () use ($account, $reason, &$locked): void {
            // Locked and re-read: parallel failures must each be counted, or
            // the lockout would trail behind distributed guessing.
            $this->entityManager->refresh($account, LockMode::PESSIMISTIC_WRITE);
            $locked = $account->registerFailure($this->clock->now());
            $this->entityManager->flush();
            $this->audit('login.failed', $account, ['reason' => $reason, 'failed_logins' => $account->failedLogins()]);
            if ($locked) {
                $this->audit('account.locked', $account, ['until' => $account->lockedUntil()?->format(\DATE_ATOM)]);
            }
        });

        throw new LoginFailed();
    }

    /**
     * @return never
     */
    private function reject(Account $account, string $reason): void
    {
        $this->audit('login.failed', $account, ['reason' => $reason, 'failed_logins' => $account->failedLogins()]);

        throw new LoginFailed();
    }

    private function checkCsrf(Request $request, string $id): void
    {
        if (!$this->csrf->isTokenValid(new CsrfToken($id, self::input($request, '_csrf_token')))) {
            throw new LoginFailed('login.error.expired');
        }
    }

    private function passport(Request $request, Account $account, string $method, ?string $csrfId): Passport
    {
        $this->authenticated = $account;
        $this->method = $method;
        $identifier = $this->identifier($account);

        return new SelfValidatingPassport(
            new UserBadge($identifier),
            null === $csrfId ? [] : [new CsrfTokenBadge($csrfId, self::input($request, '_csrf_token'))],
        );
    }

    private function throttle(Request $request, string $key): void
    {
        $address = (string) $request->getClientIp();
        $perLogin = $this->loginLimiter->create($address.'|'.hash('sha256', $key))->consume();
        // Looked at, not used up: failures are counted in onAuthenticationFailure().
        $failuresLeft = $this->addressLimiter->create($address)->consume(0)->getRemainingTokens();
        if (!$perLogin->isAccepted() || $failuresLeft < 1) {
            throw new LoginFailed('login.error.throttled');
        }
    }

    protected function pendingKey(): string
    {
        return '_keystead_login_pending_'.static::class;
    }

    public function hasPendingSecondFactor(SessionInterface $session): bool
    {
        return \is_array($session->get($this->pendingKey()));
    }

    private static function input(Request $request, string $name): string
    {
        $value = $request->request->get($name, '');

        return \is_string($value) ? substr($value, 0, self::MAX_INPUT_BYTES) : '';
    }
}
