<?php

declare(strict_types=1);

namespace Keystead\Identity\Totp;

use ParagonIE\ConstantTime\Base32;

/**
 * One-time recovery codes for a lost authenticator: ten codes of 140 random
 * bits each (ASVS 6.5.2: at least 112), shown once, stored only as hashes.
 * With that much entropy a fast hash bound to the account is sufficient (no
 * password hashing needed). Codes of 80 bits issued before 0.5 keep working
 * until they are used or replaced.
 */
final class RecoveryCodes
{
    public const int COUNT = 10;

    /** Base32 characters of a code: 28 x 5 = 140 random bits. */
    public const int LENGTH = 28;

    /**
     * @return list<string> codes like ABCD-EFGH-IJKL-MNOP-QRST-UVWX-YZ23
     */
    public static function generate(): array
    {
        $codes = [];
        for ($i = 0; $i < self::COUNT; ++$i) {
            $codes[] = self::random();
        }

        return $codes;
    }

    /**
     * A one-time code of 140 random bits in groups of four Base32
     * characters (also used for setup and activation codes).
     */
    public static function random(): string
    {
        return implode('-', str_split(substr(Base32::encodeUpperUnpadded(random_bytes(18)), 0, self::LENGTH), 4));
    }

    public static function hash(string $accountId, #[\SensitiveParameter] string $code): string
    {
        return hash('sha256', 'keystead-recovery-code-v1:'.$accountId.':'.self::normalize($code));
    }

    public static function looksLikeRecoveryCode(string $input): bool
    {
        return 1 === preg_match('/^(?:[A-Z2-7]{28}|[A-Z2-7]{16})$/D', self::normalize($input));
    }

    private static function normalize(string $code): string
    {
        return strtoupper((string) preg_replace('/[\s-]+/', '', $code));
    }
}
