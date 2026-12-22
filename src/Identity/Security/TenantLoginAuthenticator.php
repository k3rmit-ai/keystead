<?php

declare(strict_types=1);

namespace Keystead\Identity\Security;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Audit\Actor;
use Keystead\Audit\ActorType;
use Keystead\Audit\AuditTrail;
use Keystead\Identity\Account\Account;
use Keystead\Identity\Account\AccountSecrets;
use Keystead\Identity\Account\SecondFactorClaims;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Directory\DirectoryAccounts;
use Keystead\Identity\Directory\DirectoryAuthenticator;
use Keystead\Identity\Directory\DirectoryIdentity;
use Keystead\Identity\Directory\DirectoryUnavailable;
use Keystead\Identity\Directory\ExternalSignIn;
use Keystead\Identity\Directory\ExternalSignInFailed;
use Keystead\Identity\Passkey\Passkeys;
use Keystead\Identity\Password\PasswordHasher;
use Keystead\Identity\Totp\TotpVerifier;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\AuthSource;
use Keystead\Tenancy\Domain\SignInPolicy;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tenancy\Domain\TenantId;
use Keystead\Tenancy\Login\InvalidLoginName;
use Keystead\Tenancy\Login\LoginName;
use Keystead\Tenancy\Login\TenantResolver;
use Keystead\Tenancy\TenantRepository;
use Psr\Clock\ClockInterface;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;
use Symfony\Component\Routing\Generator\UrlGeneratorInterface;
use Symfony\Component\Security\Csrf\CsrfTokenManagerInterface;

/**
 * Sign-in of tenant users as DOMAIN\user at /login.
 */
final class TenantLoginAuthenticator extends TwoStepLoginAuthenticator
{
    private const string PASSKEY_OPTIONS = '_keystead_passkey_login';

    private ?string $prefix = null;
    private ?SignInPolicy $policy = null;
    private ?Tenant $tenant = null;
    private ?string $login = null;

    public function __construct(
        EntityManagerInterface $entityManager,
        PasswordHasher $passwords,
        TotpVerifier $totp,
        AccountSecrets $secrets,
        ClockInterface $clock,
        UrlGeneratorInterface $urls,
        #[Autowire(service: 'limiter.keystead_login')]
        RateLimiterFactoryInterface $loginLimiter,
        #[Autowire(service: 'limiter.keystead_login_address')]
        RateLimiterFactoryInterface $addressLimiter,
        CsrfTokenManagerInterface $csrf,
        SecondFactorClaims $claims,
        private readonly TenantResolver $resolver,
        private readonly TenantRepository $tenants,
        private readonly TenantContext $context,
        private readonly AuditTrail $trail,
        private readonly DirectoryAuthenticator $directory,
        private readonly DirectoryAccounts $directoryAccounts,
        private readonly ExternalSignIn $external,
        private readonly Passkeys $passkeys,
        #[Autowire(service: 'limiter.keystead_directory_sign_in')]
        private readonly RateLimiterFactoryInterface $directoryLimiter,
    ) {
        parent::__construct($entityManager, $passwords, $totp, $secrets, $clock, $urls, $loginLimiter, $addressLimiter, $csrf, $claims);
    }

    protected function route(string $name): string
    {
        return match ($name) {
            'login' => 'login',
            'second_factor' => 'login_second_factor',
            'setup' => 'account_second_factor',
            'external' => 'login_entra_callback',
            default => 'home',
        };
    }

    protected function findAccount(string $login): ?Account
    {
        try {
            $name = LoginName::parse($login);
        } catch (InvalidLoginName) {
            return null;
        }
        $tenant = $this->resolver->resolve($name);
        // A session that already belongs to another tenant cannot sign in
        // here; it fails like any other attempt (sign out first).
        if (null === $tenant || ($this->context->has() && !$this->context->current()->equals($tenant->id()))) {
            return null;
        }
        $this->context->enter($tenant->id());
        $this->prefix = $tenant->prefix()->value;
        $this->policy = $tenant->signInPolicy();
        $this->tenant = $tenant;
        $this->login = $name->username;

        // Unknown user names are not audited: the record would cost time the
        // unknown-tenant path does not spend, and could flood the log.
        return $this->entityManager->getRepository(TenantUser::class)->findOneBy(['usernameCanonical' => Account::canonical($name->username)]);
    }

    protected function loadPendingAccount(array $pending): ?Account
    {
        $tenantId = $pending['tenant'] ?? null;
        $userId = $pending['user'] ?? null;
        if (!\is_string($tenantId) || !\is_string($userId)) {
            return null;
        }
        try {
            $tenant = $this->tenants->find(TenantId::fromString($tenantId));
        } catch (\InvalidArgumentException) {
            return null;
        }
        if (null === $tenant || !$tenant->isActive() || ($this->context->has() && !$this->context->current()->equals($tenant->id()))) {
            return null;
        }
        $this->context->enter($tenant->id());
        $this->prefix = $tenant->prefix()->value;
        $this->policy = $tenant->signInPolicy();

        return $this->entityManager->find(TenantUser::class, $userId);
    }

    protected function passwordSignInRefusal(Account $account): ?string
    {
        if (!$account instanceof TenantUser || null === $this->policy) {
            return 'local_sign_in_disabled';
        }
        if (!$account->isLocal()) {
            if (AuthSource::Entra === $this->policy->source) {
                // Entra accounts sign in at Microsoft only; a password typed
                // here is never checked and never counted.
                return 'entra_sign_in_only';
            }

            return $this->policy->source->isDirectory() ? null : 'directory_sign_in_disabled';
        }
        if (!LocalSignIn::allows($this->policy, $account)) {
            return 'local_sign_in_disabled';
        }

        return $account->isActivationPending() ? 'activation_pending' : null;
    }

    /**
     * Directory accounts are checked against the directory (with the
     * Keystead lock checked first, so a locked account does not count
     * against the directory's own lockout).
     */
    protected function checkPassword(Account $account, #[\SensitiveParameter] string $password): bool
    {
        if (!$account instanceof TenantUser || $account->isLocal()) {
            return parent::checkPassword($account, $password);
        }
        // Same hashing cost as a local account.
        $this->passwords->verifyDummy($password);
        if (null === $this->policy || !$this->policy->source->isDirectory() || $account->isLocked($this->clock->now())
            || (!$account->isActive() && !$account->isDisabledByDirectory())) {
            return false;
        }
        // An account the directory disabled is enabled again when the directory lets the person sign in.
        $identity = $this->askDirectory($account->username(), $password);
        if (null === $identity || null === $this->tenant) {
            return false;
        }

        // Another person behind the same name resolves to null (audited as a conflict).
        return $this->directoryAccounts->account($identity, $this->tenant) === $account;
    }

    /**
     * First directory sign-in (or a renamed directory account): the account
     * is created or found by its directory id.
     */
    protected function provisionAccount(string $login, #[\SensitiveParameter] string $password): ?Account
    {
        if (null === $this->policy || null === $this->tenant || null === $this->login || !$this->policy->source->isDirectory()) {
            return null;
        }
        $identity = $this->askDirectory($this->login, $password);
        if (null === $identity) {
            return null;
        }

        // Locked or disabled in Keystead: handled like any other account afterwards.
        return $this->directoryAccounts->account($identity, $this->tenant);
    }

    /**
     * The redirect back from Microsoft Entra ID (ADR 0026): the account is
     * found or created by its Entra object id in the tenant the sign-in was
     * started for, which must still sign in through Entra ID.
     */
    protected function externalAccount(Request $request): array
    {
        try {
            $result = $this->external->finish($request);
        } catch (ExternalSignInFailed) {
            // Audited by the provider's side when the tenant is known; a
            // redirect without a matching sign-in in this session is not.
            throw new LoginFailed();
        }
        $tenant = $this->tenants->find($result->tenantId);
        if (null === $tenant || !$tenant->isActive() || ($this->context->has() && !$this->context->current()->equals($tenant->id()))) {
            throw new LoginFailed();
        }
        $this->context->enter($tenant->id());
        $this->prefix = $tenant->prefix()->value;
        $this->policy = $tenant->signInPolicy();
        $this->tenant = $tenant;
        if (AuthSource::Entra !== $this->policy->source || !$this->directory->isConfigured(AuthSource::Entra)) {
            throw new LoginFailed();
        }
        $account = $this->directoryAccounts->account($result->identity, $tenant);
        if (null === $account) {
            throw new LoginFailed();
        }

        return [$account, $result->method];
    }

    protected function externalSignInRefusal(Account $account): ?string
    {
        if (!$account instanceof TenantUser || null === $this->policy || $account->isLocal() || AuthSource::Entra !== $this->policy->source) {
            return 'external_sign_in_disabled';
        }

        return null;
    }

    /**
     * Request options for the passkeys of the account waiting for its
     * second step, as JSON for the page; the challenge stays in the
     * session. Null when there is no such account or it has no passkeys.
     */
    public function passkeyOptions(Request $request): ?string
    {
        $session = $request->getSession();
        $pending = $session->get($this->pendingKey());
        $data = [];
        foreach (\is_array($pending) ? $pending : [] as $key => $value) {
            $data[(string) $key] = $value;
        }
        if (\is_string($data['decoy'] ?? null)) {
            // Looks like the options of a real account (ADR 0037).
            return $this->passkeys->decoyOptions($data['decoy'], $request);
        }
        $account = [] === $data ? null : $this->loadPendingAccount($data);
        if (!$account instanceof TenantUser) {
            return null;
        }
        $options = $this->passkeys->requestOptions($account, $request, self::PASSKEY_ONLY === ($data['method'] ?? null));
        if (null === $options) {
            $session->remove(self::PASSKEY_OPTIONS);

            return null;
        }
        $session->set(self::PASSKEY_OPTIONS, ['account' => $account->id(), 'options' => $options]);

        return $options;
    }

    protected function checkPasskey(Account $account, string $answer, Request $request): bool
    {
        $session = $request->getSession();
        $stored = $session->get(self::PASSKEY_OPTIONS);
        // One answer per challenge.
        $session->remove(self::PASSKEY_OPTIONS);
        if (!$account instanceof TenantUser || !\is_array($stored) || ($stored['account'] ?? null) !== $account->id() || !\is_string($stored['options'] ?? null)) {
            return false;
        }

        return null !== $this->passkeys->verify($account, $stored['options'], $answer, $request);
    }

    protected function passkeySignInAccount(string $login): ?Account
    {
        $account = $this->findAccount($login);
        if (!$account instanceof TenantUser || null !== $this->passkeySignInRefusal($account) || [] === $this->passkeys->of($account)) {
            return null;
        }

        return $account;
    }

    /**
     * Allowed by the tenant, and for accounts that may sign in at Keystead
     * at all (not Entra accounts, which sign in at Microsoft).
     */
    protected function passkeySignInRefusal(Account $account): ?string
    {
        if (null === $this->policy || !$this->policy->passkeySignIn) {
            return 'passkey_sign_in_disabled';
        }

        return $this->passwordSignInRefusal($account);
    }

    protected function hasKeysteadPassword(Account $account): bool
    {
        return !$account instanceof TenantUser || $account->isLocal();
    }

    private function askDirectory(string $username, #[\SensitiveParameter] string $password): ?DirectoryIdentity
    {
        if (null === $this->policy || !$this->directory->isConfigured($this->policy->source)) {
            return null;
        }
        // Per tenant and name from any address, so neither a known nor an
        // unknown name can be driven into the directory's own lockout.
        $limiter = $this->directoryLimiter->create(($this->prefix ?? '?').'|'.hash('sha256', Account::canonical($username)));
        if (!$limiter->consume()->isAccepted()) {
            throw new LoginFailed();
        }
        try {
            $identity = $this->directory->authenticate($username, $password);
            if (null !== $identity) {
                $limiter->reset();
            }

            return $identity;
        } catch (DirectoryUnavailable) {
            // Audited by the directory, once per outage; not the user's fault, not counted.
            throw new LoginFailed();
        }
    }

    protected function pendingData(Account $account): array
    {
        \assert($account instanceof TenantUser);

        return ['tenant' => $account->tenantId()->value, 'user' => $account->id()];
    }

    protected function identifier(Account $account): string
    {
        \assert($account instanceof TenantUser);

        return $account->tenantId()->value.'/'.$account->id();
    }

    protected function audit(string $action, ?Account $account, array $context = []): void
    {
        $actor = null === $account
            ? Actor::of(ActorType::User, null, 'unknown')
            : Actor::of(ActorType::User, $account->id(), ($this->prefix ?? '?').'\\'.$account->username());
        $this->trail->recordTenantEvent($action, $actor, $context, 'user', $account?->id());
    }
}
