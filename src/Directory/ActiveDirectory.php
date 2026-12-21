<?php

declare(strict_types=1);

namespace Keystead\Directory;

/**
 * Active Directory specifics: account states, objectGUID and SID formats.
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
     * The binary objectGUID for a GUID in text form; the inverse of guid().
     */
    public static function guidBytes(string $guid): ?string
    {
        if (1 !== preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/D', strtolower($guid))) {
            return null;
        }
        $hex = str_replace('-', '', strtolower($guid));
        $swap = static fn (string $part): string => implode('', array_reverse(str_split($part, 2)));
        $bytes = hex2bin($swap(substr($hex, 0, 8)).$swap(substr($hex, 8, 4)).$swap(substr($hex, 12, 4)).substr($hex, 16));

        return false === $bytes ? null : $bytes;
    }

    /**
     * The relative id (last sub-authority) of a binary SID, as in
     * primaryGroupID.
     */
    public static function rid(string $sid): ?int
    {
        if (!self::isSid($sid)) {
            return null;
        }
        $rid = unpack('V', substr($sid, -4));
        $value = \is_array($rid) ? ($rid[1] ?? null) : null;

        return \is_int($value) ? $value : null;
    }

    /**
     * The SID of the account's primary group: the account's own SID with
     * the last sub-authority replaced by primaryGroupID.
     */
    public static function primaryGroupSid(?string $userSid, ?string $primaryGroupId): ?string
    {
        if (null === $userSid || null === $primaryGroupId || !self::isSid($userSid) || 1 !== preg_match('/^\d{1,10}$/D', $primaryGroupId) || (int) $primaryGroupId > 0xFFFFFFFF) {
            return null;
        }

        return substr($userSid, 0, -4).pack('V', (int) $primaryGroupId);
    }

    /**
     * A binary value as an LDAP filter value (every byte escaped).
     */
    public static function filterBytes(string $bytes): string
    {
        return '' === $bytes ? '' : '\\'.implode('\\', str_split(bin2hex($bytes), 2));
    }

    /**
     * Revision 1, 1 to 15 sub-authorities of four bytes each.
     */
    private static function isSid(string $sid): bool
    {
        $length = \strlen($sid);
        if ($length < 12 || 1 !== \ord($sid[0])) {
            return false;
        }
        $count = \ord($sid[1]);

        return $count >= 1 && $count <= 15 && $length === 8 + 4 * $count;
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
