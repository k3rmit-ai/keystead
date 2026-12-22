<?php

declare(strict_types=1);

namespace Keystead\Identity\Password;

/**
 * Rules for new passwords (OWASP ASVS V6.2): at least 12 and at most 128
 * characters, any characters allowed, no composition rules, not based on
 * the user name, not one of the 10 000 most common passwords. A check
 * against breached passwords follows with the password health features.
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
    public static function problem(#[\SensitiveParameter] string $password, string $username, int $minLength = self::MIN_LENGTH): ?string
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
        if (CommonPasswords::contains($password)) {
            return 'The password is one of the most common passwords.';
        }

        return null;
    }
}
