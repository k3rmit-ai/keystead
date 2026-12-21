<?php

declare(strict_types=1);

namespace Keystead\Directory;

/**
 * Active Directory specifics: account states and the objectGUID format.
 */
final class ActiveDirectory
{
    /** userAccountControl: the account is disabled. */
    public const int ACCOUNTDISABLE = 0x0002;
    /** userAccountControl: the account is locked out (not always maintained; binds fail anyway). */
    public const int LOCKOUT = 0x0010;
    /** accountExpires values meaning "never". */
    private const array NEVER = ['0', '9223372036854775807'];
    /** Seconds between 1601-01-01 (Windows file time) and 1970-01-01. */
    private const int EPOCH_OFFSET = 11644473600;

    /**
     * Whether the account can sign in according to userAccountControl and
     * accountExpires (a locked or expired password makes the bind fail).
     */
    public static function isUsable(?string $userAccountControl, ?string $accountExpires, \DateTimeImmutable $now): bool
    {
        if (null !== $userAccountControl) {
            if (1 !== preg_match('/^\d{1,10}$/', $userAccountControl)) {
                return false;
            }
            if (0 !== ((int) $userAccountControl & (self::ACCOUNTDISABLE | self::LOCKOUT))) {
                return false;
            }
        }
        if (null === $accountExpires || \in_array($accountExpires, self::NEVER, true)) {
            return true;
        }
        if (1 !== preg_match('/^\d{1,19}$/', $accountExpires)) {
            return false;
        }
        $expires = intdiv((int) $accountExpires, 10_000_000) - self::EPOCH_OFFSET;

        return $expires > $now->getTimestamp();
    }

    /**
     * The objectGUID (16 bytes, the first three fields little-endian) in
     * the usual text form.
     */
    public static function guid(string $binary): ?string
    {
        if (16 !== \strlen($binary)) {
            return null;
        }
        $hex = bin2hex($binary);
        $swap = static fn (string $part): string => implode('', array_reverse(str_split($part, 2)));

        return strtolower(\sprintf('%s-%s-%s-%s-%s', $swap(substr($hex, 0, 8)), $swap(substr($hex, 8, 4)), $swap(substr($hex, 12, 4)), substr($hex, 16, 4), substr($hex, 20, 12)));
    }
}
