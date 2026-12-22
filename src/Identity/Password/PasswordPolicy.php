<?php

declare(strict_types=1);

namespace Keystead\Identity\Password;

/**
 * Rules for new passwords (OWASP ASVS V6.2): at least 12 and at most 128
 * characters, any characters allowed, no composition rules, not based on
 * the user name or other context words (tenant prefix and name,
 * "keystead"), not one of the 10 000 most common passwords. Breached
 * passwords are checked by BreachedPasswords where switched on.
 */
final class PasswordPolicy
{
    public const int MIN_LENGTH = 12;
    public const int MAX_LENGTH = 128;

    /**
     * @param int $minLength a tenant's stricter minimum; never below MIN_LENGTH
     *
     * @return ?string the problem, or null when the password is acceptable
     */
    /** Always a context word, whatever the tenant. */
    public const string PRODUCT = 'keystead';

    /**
     * @param list<string> $contextWords further words that must not appear (tenant prefix, tenant name); shorter than 4 characters are ignored
     */
    public static function problem(#[\SensitiveParameter] string $password, string $username, int $minLength = self::MIN_LENGTH, array $contextWords = []): ?string
    {
        $minLength = max(self::MIN_LENGTH, min(self::MAX_LENGTH, $minLength));
        if (!mb_check_encoding($password, 'UTF-8')) {
            return 'The password is not valid text.';
        }
        $length = mb_strlen($password);
        if ($length < $minLength) {
            return \sprintf('The password needs at least %d characters.', $minLength);
        }
        if ($length > self::MAX_LENGTH) {
            return \sprintf('The password may have at most %d characters.', self::MAX_LENGTH);
        }
        if (1 === preg_match('/^(.)\1*$/us', $password)) {
            return 'The password must not repeat a single character.';
        }
        $user = mb_strtolower($username);
        if (mb_strlen($user) >= 3 && str_contains(mb_strtolower($password), $user)) {
            return 'The password must not contain the user name.';
        }
        $lower = mb_strtolower($password);
        foreach ([self::PRODUCT, ...$contextWords] as $word) {
            $word = mb_strtolower(trim($word));
            if (mb_strlen($word) >= 4 && str_contains($lower, $word)) {
                return 'The password must not contain the name of the tenant or of Keystead.';
            }
        }
        if (CommonPasswords::contains($password)) {
            return 'The password is one of the most common passwords.';
        }

        return null;
    }
}
