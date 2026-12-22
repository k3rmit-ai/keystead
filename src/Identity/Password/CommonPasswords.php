<?php

declare(strict_types=1);

namespace Keystead\Identity\Password;

/**
 * The 10 000 most common passwords that are long enough for the password
 * policy (ASVS 6.2.4 asks for at least the top 3000), compared without
 * case. Source and licence: common-passwords.LICENSE beside the list.
 */
final class CommonPasswords
{
    /** @var array<string, true>|null */
    private static ?array $list = null;

    public static function contains(#[\SensitiveParameter] string $password): bool
    {
        return isset(self::list()[mb_strtolower(trim($password))]);
    }

    /**
     * @return array<string, true>
     */
    private static function list(): array
    {
        if (null === self::$list) {
            $lines = file(__DIR__.'/common-passwords.txt', \FILE_IGNORE_NEW_LINES | \FILE_SKIP_EMPTY_LINES);
            if (false === $lines) {
                throw new \RuntimeException('The list of common passwords is missing.');
            }
            self::$list = array_fill_keys($lines, true);
        }

        return self::$list;
    }
}
