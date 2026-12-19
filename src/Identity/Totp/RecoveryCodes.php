<?php

declare(strict_types=1);

namespace Keystead\Identity\Totp;

use ParagonIE\ConstantTime\Base32;

/**
 * One-time recovery codes for a lost authenticator: ten codes of 80 random
 * bits each, shown once, stored only as hashes. With that much entropy a
 * fast hash bound to the account is sufficient (no password hashing needed).
 */
final class RecoveryCodes
{
    public const int COUNT = 10;

    /**
     * @return list<string> codes like ABCD-EFGH-IJKL-MNOP
     */
    public static function generate(): array
    {
        $codes = [];
        for ($i = 0; $i < self::COUNT; ++$i) {
            $codes[] = implode('-', str_split(Base32::encodeUpperUnpadded(random_bytes(10)), 4));
        }

        return $codes;
    }

    public static function hash(string $accountId, #[\SensitiveParameter] string $code): string
    {
        return hash('sha256', 'keystead-recovery-code-v1:'.$accountId.':'.self::normalize($code));
    }

    public static function looksLikeRecoveryCode(string $input): bool
    {
        return 1 === preg_match('/^[A-Z2-7]{16}$/D', self::normalize($input));
    }

    private static function normalize(string $code): string
    {
        return strtoupper((string) preg_replace('/[\s-]+/', '', $code));
    }
}
