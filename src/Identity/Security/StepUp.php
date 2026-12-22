<?php

declare(strict_types=1);

namespace Keystead\Identity\Security;

use Keystead\Audit\Actor;
use Keystead\Audit\AuditTrail;
use Keystead\Identity\Account\Account;
use Keystead\Identity\Account\AccountSecrets;
use Keystead\Identity\Account\PlatformAdmin;
use Keystead\Identity\Account\SecondFactorClaims;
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
 *   series of actions needs one code; destructive actions ask for a code
 *   of their own ($fresh).
 * - Attempts are rate-limited (5 per minute per account); failures and
 *   throttling are audited.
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
     * Tenant users: must run with the user's tenant selected. Failures of
     * platform administrators go to the platform chain.
     *
     * @return 'ok'|'invalid'|'throttled'
     */
    public function confirm(Account $user, #[\SensitiveParameter] string $code, Actor $actor, string $purpose, SessionInterface $session, bool $fresh = false): string
    {
        if (!$fresh && $this->isRecent($session, $user->id())) {
            return 'ok';
        }
        if (!$this->limiter->create('step-up|'.$user->id())->consume()->isAccepted()) {
            $this->audit($user, 'step_up.throttled', $actor, $purpose);

            return 'throttled';
        }
        $secret = $this->secrets->totpSecret($user);
        $step = null === $secret ? null : $this->totp->matchingStep($secret, substr($code, 0, 32));
        if (null !== $step && $this->claims->claimTotpStep($user, $step)) {
            // A new session id with the raised assurance (ASVS 7.2.4): an id
            // seen before the confirmation is worth nothing afterwards.
            $session->migrate(true);
            $session->set(self::SESSION_KEY, ['account' => $user->id(), 'at' => time()]);

            return 'ok';
        }
        $this->audit($user, 'step_up.failed', $actor, $purpose);

        return 'invalid';
    }

    private function audit(Account $user, string $action, Actor $actor, string $purpose): void
    {
        if ($user instanceof PlatformAdmin) {
            $this->trail->recordPlatformEvent($action, $actor, ['purpose' => $purpose], 'platform_admin', $user->id());
        } else {
            $this->trail->recordTenantEvent($action, $actor, ['purpose' => $purpose], 'user', $user->id());
        }
    }
}
