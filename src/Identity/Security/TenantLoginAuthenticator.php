<?php

declare(strict_types=1);

namespace Keystead\Identity\Security;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Audit\Actor;
use Keystead\Audit\ActorType;
use Keystead\Audit\AuditTrail;
use Keystead\Identity\Account\Account;
use Keystead\Identity\Account\AccountSecrets;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Password\PasswordHasher;
use Keystead\Identity\Totp\TotpVerifier;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\TenantId;
use Keystead\Tenancy\Login\InvalidLoginName;
use Keystead\Tenancy\Login\LoginName;
use Keystead\Tenancy\Login\TenantResolver;
use Keystead\Tenancy\TenantRepository;
use Psr\Clock\ClockInterface;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;
use Symfony\Component\Routing\Generator\UrlGeneratorInterface;

/**
 * Sign-in of tenant users as DOMAIN\user at /login.
 */
final class TenantLoginAuthenticator extends TwoStepLoginAuthenticator
{
    private ?string $prefix = null;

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
        private readonly TenantResolver $resolver,
        private readonly TenantRepository $tenants,
        private readonly TenantContext $context,
        private readonly AuditTrail $trail,
    ) {
        parent::__construct($entityManager, $passwords, $totp, $secrets, $clock, $urls, $loginLimiter, $addressLimiter);
    }

    protected function route(string $name): string
    {
        return match ($name) {
            'login' => 'login',
            'second_factor' => 'login_second_factor',
            'setup' => 'account_second_factor',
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
        if (null === $tenant) {
            return null;
        }
        $this->context->enter($tenant->id());
        $this->prefix = $tenant->prefix()->value;
        $user = $this->entityManager->getRepository(TenantUser::class)->findOneBy(['usernameCanonical' => Account::canonical($name->username)]);
        if (null === $user) {
            $this->trail->recordTenantEvent('login.failed', Actor::of(ActorType::User, null, mb_substr($name->username, 0, 190)), ['reason' => 'unknown_user']);
        }

        return $user;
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
        if (null === $tenant || !$tenant->isActive()) {
            return null;
        }
        $this->context->enter($tenant->id());
        $this->prefix = $tenant->prefix()->value;

        return $this->entityManager->find(TenantUser::class, $userId);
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
