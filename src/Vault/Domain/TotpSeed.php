<?php

declare(strict_types=1);

namespace Keystead\Vault\Domain;

use ParagonIE\ConstantTime\Base32;

/**
 * The value of a TOTP field (ADR 0031): an otpauth://totp/ URI or a bare
 * Base32 secret. Validated when an item is saved; the code itself is
 * computed in the browser after the reveal.
 */
final class TotpSeed
{
    public const array ALGORITHMS = ['SHA1', 'SHA256', 'SHA512'];

    /**
     * @return bool whether the value is a usable TOTP seed
     */
    public static function isValid(#[\SensitiveParameter] string $value): bool
    {
        $value = trim($value);
        if (str_starts_with(strtolower($value), 'otpauth://')) {
            return self::validUri($value);
        }

        return self::validSecret($value);
    }

    private static function validUri(string $uri): bool
    {
        $parts = parse_url($uri);
        if (!\is_array($parts) || 'otpauth' !== strtolower($parts['scheme'] ?? '') || 'totp' !== strtolower($parts['host'] ?? '')) {
            return false;
        }
        parse_str($parts['query'] ?? '', $query);
        $secret = $query['secret'] ?? null;
        $algorithm = strtoupper(\is_string($query['algorithm'] ?? null) ? $query['algorithm'] : 'SHA1');
        $digits = $query['digits'] ?? '6';
        $period = $query['period'] ?? '30';

        return \is_string($secret) && self::validSecret($secret)
            && \in_array($algorithm, self::ALGORITHMS, true)
            && \is_string($digits) && 1 === preg_match('/^[6-8]$/D', $digits)
            && \is_string($period) && 1 === preg_match('/^[0-9]{2,3}$/D', $period) && (int) $period >= 15 && (int) $period <= 120;
    }

    private static function validSecret(string $secret): bool
    {
        $normalized = strtoupper((string) preg_replace('/[\s-]+/', '', $secret));
        $normalized = rtrim($normalized, '=');
        if (1 !== preg_match('/^[A-Z2-7]{16,128}$/D', $normalized)) {
            return false;
        }
        try {
            return '' !== Base32::decodeUpper(str_pad($normalized, (int) (ceil(\strlen($normalized) / 8) * 8), '='));
        } catch (\Throwable) {
            return false;
        }
    }
}
