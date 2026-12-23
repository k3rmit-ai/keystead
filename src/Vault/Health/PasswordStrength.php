<?php

declare(strict_types=1);

namespace Keystead\Vault\Health;

/**
 * A rough strength score 0 (very weak) to 4 (strong) for the password
 * health overview (ADR 0040): the guessing entropy of length and
 * character classes, after taking away repeated characters, runs such as
 * "abc" or "321", and for one word with digits or symbols at the end. A heuristic for
 * pointing at weak passwords, not a proof of strength.
 */
final class PasswordStrength
{
    public const int VERY_WEAK = 0;
    public const int WEAK = 1;
    public const int FAIR = 2;
    public const int GOOD = 3;
    public const int STRONG = 4;

    public static function bits(#[\SensitiveParameter] string $password): float
    {
        $chars = preg_split('//u', $password, -1, \PREG_SPLIT_NO_EMPTY);
        if (false === $chars || [] === $chars) {
            return 0.0;
        }
        $alphabet = 0;
        foreach (['/\p{Ll}/u' => 26, '/\p{Lu}/u' => 26, '/\p{Nd}/u' => 10, '/[^\p{L}\p{Nd}]/u' => 33] as $pattern => $size) {
            if (1 === preg_match($pattern, $password)) {
                $alphabet += $size;
            }
        }
        if (1 === preg_match('/[^\x00-\x7F]/u', $password)) {
            $alphabet += 40;
        }
        // Characters that repeat or continue a run add (almost) nothing.
        $effective = 0.0;
        $previous = null;
        foreach ($chars as $char) {
            $code = mb_ord($char);
            if (null === $previous) {
                $effective += 1.0;
            } elseif ($code === $previous || 1 === abs($code - $previous)) {
                $effective += 0.2;
            } else {
                $effective += 1.0;
            }
            $previous = $code;
        }

        $bits = $effective * log(max(2, $alphabet), 2);
        // "Summer2024!": one word (about 16 bits as a guess from a
        // dictionary), a few digits and symbols at the end.
        if (1 === preg_match('/^\p{Lu}?\p{Ll}+(\p{Nd}{0,4})([^\p{L}\p{Nd}]{0,2})$/u', $password, $parts)) {
            $bits = min($bits, 16 + 3.3 * mb_strlen($parts[1]) + 5 * mb_strlen($parts[2]));
        }

        return $bits;
    }

    public static function score(#[\SensitiveParameter] string $password): int
    {
        $bits = self::bits($password);

        return match (true) {
            $bits >= 80 => self::STRONG,
            $bits >= 60 => self::GOOD,
            $bits >= 45 => self::FAIR,
            $bits >= 28 => self::WEAK,
            default => self::VERY_WEAK,
        };
    }
}
