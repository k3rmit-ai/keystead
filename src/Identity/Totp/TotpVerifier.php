<?php

declare(strict_types=1);

namespace Keystead\Identity\Totp;

use OTPHP\TOTP;
use Psr\Clock\ClockInterface;

/**
 * Time-based one-time passwords (RFC 6238: SHA-1, 6 digits, 30 seconds) via
 * spomky-labs/otphp. A code is accepted for the current time step and one
 * step before or after (clock drift); the caller rejects steps that were
 * already used.
 */
final readonly class TotpVerifier
{
    public const int PERIOD = 30;
    public const int DIGITS = 6;

    public function __construct(private ClockInterface $clock)
    {
    }

    /**
     * A new random secret (160 bits, base32).
     *
     * @return non-empty-string
     */
    public function generateSecret(): string
    {
        return TOTP::generate($this->clock, 20)->getSecret();
    }

    /**
     * @param non-empty-string $secret
     * @param non-empty-string $issuer
     * @param non-empty-string $label
     */
    public function provisioningUri(#[\SensitiveParameter] string $secret, string $issuer, string $label): string
    {
        $totp = TOTP::createFromSecret($secret, $this->clock);
        $totp->setIssuer($issuer);
        $totp->setLabel($label);

        return $totp->getProvisioningUri();
    }

    /**
     * The time step a valid code belongs to, or null.
     */
    public function matchingStep(#[\SensitiveParameter] string $secret, string $code): ?int
    {
        $code = preg_replace('/\s+/', '', $code) ?? '';
        if ('' === $secret || 1 !== preg_match('/^\d{6}$/D', $code)) {
            return null;
        }
        $totp = TOTP::createFromSecret($secret, $this->clock);
        $now = $this->clock->now()->getTimestamp();
        $matched = null;
        foreach ([-1, 0, 1] as $offset) {
            $time = max(0, $now + $offset * self::PERIOD);
            // Compare every candidate (constant time, no early exit).
            if (hash_equals($totp->at($time), $code)) {
                $matched = intdiv($time, self::PERIOD);
            }
        }

        return $matched;
    }
}
