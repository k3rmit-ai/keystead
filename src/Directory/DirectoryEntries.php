<?php

declare(strict_types=1);

namespace Keystead\Directory;

use Keystead\Directory\Domain\DirectoryConnection;
use Keystead\Directory\Domain\DirectoryGroup;
use Keystead\Directory\Ldap\LdapEntry;
use Keystead\Identity\Directory\DirectoryIdentity;
use Psr\Clock\ClockInterface;

/**
 * Reads users and groups from search results, and builds the filters that
 * find them again by their stable id.
 */
final readonly class DirectoryEntries
{
    public function __construct(private ClockInterface $clock)
    {
    }

    /**
     * @return list<string>
     */
    public function userAttributes(DirectoryConnection $connection): array
    {
        $attributes = [$connection->loginAttribute(), $connection->displayNameAttribute(), $connection->emailAttribute(), $connection->idAttribute(), 'cn'];
        if ($connection->isActiveDirectory()) {
            array_push($attributes, 'userAccountControl', 'accountExpires', 'objectSid', 'primaryGroupID');
        }

        return array_values(array_unique($attributes));
    }

    public function user(LdapEntry $entry, DirectoryConnection $connection): ?DirectoryUser
    {
        $id = self::id($entry, $connection);
        $login = $entry->first($connection->loginAttribute());
        if (null === $id || null === $login || '' === $entry->dn) {
            return null;
        }
        $usable = !$connection->isActiveDirectory()
            || ActiveDirectory::isUsable($entry->first('userAccountControl'), $entry->first('accountExpires'), $this->clock->now());
        $displayName = $entry->first($connection->displayNameAttribute()) ?? $entry->first('cn') ?? $login;
        $primaryGroupSid = $connection->isActiveDirectory() ? ActiveDirectory::primaryGroupSid($entry->first('objectSid'), $entry->first('primaryGroupID')) : null;

        return new DirectoryUser($entry->dn, new DirectoryIdentity($id, $login, $displayName, $entry->first($connection->emailAttribute())), $usable, $primaryGroupSid);
    }

    /**
     * @return list<string>
     */
    public function groupAttributes(DirectoryConnection $connection, bool $withMembers): array
    {
        $attributes = [$connection->idAttribute(), $connection->groupNameAttribute(), 'cn'];
        if ($connection->isActiveDirectory()) {
            $attributes[] = 'objectSid';
        }
        if ($withMembers) {
            $attributes[] = $connection->memberAttribute();
        }

        return array_values(array_unique($attributes));
    }

    public function group(LdapEntry $entry, DirectoryConnection $connection): ?DirectoryGroup
    {
        $id = self::id($entry, $connection);
        if (null === $id || '' === $entry->dn || \strlen($entry->dn) > DirectoryConnection::MAX_DN_LENGTH) {
            return null;
        }

        return new DirectoryGroup($id, $entry->dn, $entry->first($connection->groupNameAttribute()) ?? $entry->first('cn') ?? '');
    }

    /**
     * The entry's stable id: exactly one value of the id attribute, the
     * objectGUID in its text form, other ids in lower case.
     */
    public static function id(LdapEntry $entry, DirectoryConnection $connection): ?string
    {
        $values = $entry->all($connection->idAttribute());
        if (1 !== \count($values)) {
            return null;
        }
        $id = 'objectguid' === strtolower($connection->idAttribute())
            ? ActiveDirectory::guid($values[0])
            : (mb_check_encoding($values[0], 'UTF-8') ? strtolower(trim($values[0])) : null);

        return null === $id || '' === $id || \strlen($id) > 64 ? null : $id;
    }

    /**
     * A filter that matches the entry with this stable id.
     */
    public static function idFilter(DirectoryConnection $connection, string $id): ?string
    {
        if ('objectguid' === strtolower($connection->idAttribute())) {
            $bytes = ActiveDirectory::guidBytes($id);

            return null === $bytes ? null : \sprintf('(objectGUID=%s)', ActiveDirectory::filterBytes($bytes));
        }

        return \sprintf('(%s=%s)', $connection->idAttribute(), ldap_escape($id, '', \LDAP_ESCAPE_FILTER));
    }

    /**
     * A DN in a form two spellings of the same DN share: attribute names
     * and values in lower case, no spaces around separators.
     */
    public static function normalizeDn(string $dn): string
    {
        return strtolower((string) preg_replace('/\s*([,=+])\s*/', '$1', trim($dn)));
    }
}
