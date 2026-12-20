<?php

declare(strict_types=1);

namespace Keystead\Identity\Security;

use Keystead\Audit\Actor;
use Keystead\Audit\AuditTrail;
use Keystead\Identity\Account\AccountSecrets;
use Keystead\Identity\Account\SecondFactorClaims;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Totp\TotpVerifier;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;

/**
 * Confirms a sensitive change with a fresh TOTP code (ASVS 5.0 V7.5
 * re-authentication), so a taken-over session alone cannot make it.
 *
 * The code is claimed like at sign-in: each time step works once, also
 * across sign-in and step-up. Attempts share the per-login rate limit
 * (5 per minute); failures are audited.
 */
final readonly class StepUp
{
    public function __construct(
        private AccountSecrets $secrets,
        private TotpVerifier $totp,
        private SecondFactorClaims $claims,
        private AuditTrail $trail,
        #[Autowire(service: 'limiter.keystead_login')]
        private RateLimiterFactoryInterface $limiter,
    ) {
    }

    /**
     * Must run with the user's tenant selected.
     *
     * @return 'ok'|'invalid'|'throttled'
     */
    public function confirm(TenantUser $user, #[\SensitiveParameter] string $code, Actor $actor, string $purpose): string
    {
        if (!$this->limiter->create('step-up|'.$user->id())->consume()->isAccepted()) {
            return 'throttled';
        }
        $secret = $this->secrets->totpSecret($user);
        $step = null === $secret ? null : $this->totp->matchingStep($secret, substr($code, 0, 32));
        if (null !== $step && $this->claims->claimTotpStep($user, $step)) {
            return 'ok';
        }
        $this->trail->recordTenantEvent('step_up.failed', $actor, ['purpose' => $purpose], 'user', $user->id());

        return 'invalid';
    }
}
