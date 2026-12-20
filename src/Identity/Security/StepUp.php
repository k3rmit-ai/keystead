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
use Symfony\Component\HttpFoundation\Session\SessionInterface;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;

/**
 * Confirms sensitive administration with a fresh TOTP code (ASVS 5.0 V7.5
 * re-authentication), so a taken-over session alone cannot do it.
 *
 * - The code is claimed like at sign-in: each time step works once, also
 *   across sign-in and step-up.
 * - A confirmation stays valid for WINDOW_SECONDS in this session, so a
 *   series of actions needs one code.
 * - Attempts are rate-limited (5 per minute per account); failures are
 *   audited.
 */
final readonly class StepUp
{
    public const int WINDOW_SECONDS = 300;
    private const string SESSION_KEY = '_keystead_step_up';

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
     * Whether the account confirmed a code in this session recently.
     */
    public function isRecent(SessionInterface $session, string $accountId): bool
    {
        $stored = $session->get(self::SESSION_KEY);

        return \is_array($stored) && ($stored['account'] ?? null) === $accountId
            && \is_int($stored['at'] ?? null) && time() - $stored['at'] <= self::WINDOW_SECONDS;
    }

    /**
     * 'ok' when the session has a recent confirmation or $code is valid.
     * Must run with the user's tenant selected.
     *
     * @return 'ok'|'invalid'|'throttled'
     */
    public function confirm(TenantUser $user, #[\SensitiveParameter] string $code, Actor $actor, string $purpose, SessionInterface $session): string
    {
        if ($this->isRecent($session, $user->id())) {
            return 'ok';
        }
        if (!$this->limiter->create('step-up|'.$user->id())->consume()->isAccepted()) {
            return 'throttled';
        }
        $secret = $this->secrets->totpSecret($user);
        $step = null === $secret ? null : $this->totp->matchingStep($secret, substr($code, 0, 32));
        if (null !== $step && $this->claims->claimTotpStep($user, $step)) {
            $session->set(self::SESSION_KEY, ['account' => $user->id(), 'at' => time()]);

            return 'ok';
        }
        $this->trail->recordTenantEvent('step_up.failed', $actor, ['purpose' => $purpose], 'user', $user->id());

        return 'invalid';
    }
}
