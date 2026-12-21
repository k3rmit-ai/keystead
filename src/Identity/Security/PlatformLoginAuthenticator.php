<?php

declare(strict_types=1);

namespace Keystead\Identity\Security;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Audit\Actor;
use Keystead\Audit\ActorType;
use Keystead\Audit\AuditTrail;
use Keystead\Identity\Account\Account;
use Keystead\Identity\Account\AccountSecrets;
use Keystead\Identity\Account\PlatformAdmin;
use Keystead\Identity\Account\SecondFactorClaims;
use Keystead\Identity\Password\PasswordHasher;
use Keystead\Identity\Totp\TotpVerifier;
use Psr\Clock\ClockInterface;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;
use Symfony\Component\Routing\Generator\UrlGeneratorInterface;
use Symfony\Component\Security\Csrf\CsrfTokenManagerInterface;

/**
 * Sign-in of platform administrators at /platform/login, without a prefix.
 */
final class PlatformLoginAuthenticator extends TwoStepLoginAuthenticator
{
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
        private readonly AuditTrail $trail,
    ) {
        parent::__construct($entityManager, $passwords, $totp, $secrets, $clock, $urls, $loginLimiter, $addressLimiter, $csrf, $claims);
    }

    protected function route(string $name): string
    {
        return match ($name) {
            'login' => 'platform_login',
            'second_factor' => 'platform_login_second_factor',
            'setup' => 'platform_account_second_factor',
            'external' => '',
            default => 'platform_home',
        };
    }

    protected function findAccount(string $login): ?Account
    {
        if (str_contains($login, '\\')) {
            return null;
        }

        return $this->entityManager->getRepository(PlatformAdmin::class)->findOneBy(['usernameCanonical' => Account::canonical($login)]);
    }

    protected function loadPendingAccount(array $pending): ?Account
    {
        $id = $pending['admin'] ?? null;

        return \is_string($id) ? $this->entityManager->find(PlatformAdmin::class, $id) : null;
    }

    protected function pendingData(Account $account): array
    {
        return ['admin' => $account->id()];
    }

    protected function identifier(Account $account): string
    {
        return 'platform/'.$account->id();
    }

    protected function audit(string $action, ?Account $account, array $context = []): void
    {
        $actor = Actor::of(ActorType::PlatformAdmin, $account?->id(), $account?->username() ?? 'unknown');
        $this->trail->recordPlatformEvent('platform_admin.'.$action, $actor, $context, 'platform_admin', $account?->id());
    }
}
