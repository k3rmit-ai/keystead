<?php

declare(strict_types=1);

namespace Keystead\Directory;

use Keystead\Directory\Domain\DirectoryConnection;
use Keystead\Directory\Ldap\LdapClient;
use Keystead\Directory\Ldap\LdapEntry;
use Keystead\Identity\Directory\DirectoryAuthenticator;
use Keystead\Identity\Directory\DirectoryIdentity;
use Keystead\Identity\Directory\DirectoryUnavailable;
use Keystead\Tenancy\Domain\AuthSource;
use Psr\Clock\ClockInterface;

/**
 * Directory sign-in for Active Directory and generic LDAP (ADR 0024):
 *
 * 1. connect (encrypted, certificate verified, servers in order) and bind
 *    the service account;
 * 2. find exactly one user by the login attribute below the base DN, with
 *    the name escaped against LDAP injection;
 * 3. refuse accounts Active Directory reports disabled, locked or expired;
 * 4. bind as the user with the password (never an empty one).
 */
final readonly class LdapDirectory implements DirectoryAuthenticator
{
    public function __construct(
        private DirectoryConnections $connections,
        private ClockInterface $clock,
    ) {
    }

    public function configuredSource(): ?AuthSource
    {
        return $this->connections->current()?->type();
    }

    public function authenticate(string $username, #[\SensitiveParameter] string $password): ?DirectoryIdentity
    {
        $connection = $this->connections->current();
        if (null === $connection || '' === $password || '' === $username || \strlen($username) > 256) {
            return null;
        }
        $client = $this->open($connection);
        try {
            $user = $this->find($client, $connection, $username);
            if (null === $user || !$user->usable) {
                return null;
            }

            return $client->checkPassword($user->dn, $password) ? $user->identity : null;
        } finally {
            $client->close();
        }
    }

    /**
     * @throws DirectoryUnavailable
     */
    public function open(DirectoryConnection $connection): LdapClient
    {
        // The client keeps the password for re-binding and wipes it when it closes.
        return LdapClient::open($connection, $this->connections->bindPassword($connection));
    }

    /**
     * The one user with this sign-in name, or null when there is none or
     * the name is ambiguous.
     *
     * @throws DirectoryUnavailable
     */
    public function find(LdapClient $client, DirectoryConnection $connection, string $username): ?DirectoryUser
    {
        $filter = \sprintf('(&%s(%s=%s))', $connection->userFilter(), $connection->loginAttribute(), ldap_escape($username, '', \LDAP_ESCAPE_FILTER));
        $attributes = [$connection->loginAttribute(), $connection->displayNameAttribute(), $connection->emailAttribute(), $connection->idAttribute(), 'cn'];
        if ($connection->isActiveDirectory()) {
            array_push($attributes, 'userAccountControl', 'accountExpires');
        }
        $entries = iterator_to_array($client->search($connection->baseDn(), $filter, array_values(array_unique($attributes)), 2, 2), false);
        if (1 !== \count($entries)) {
            return null;
        }

        return $this->user($entries[0], $connection);
    }

    private function user(LdapEntry $entry, DirectoryConnection $connection): ?DirectoryUser
    {
        $rawId = $entry->first($connection->idAttribute());
        $login = $entry->first($connection->loginAttribute());
        if (null === $rawId || null === $login || '' === $entry->dn) {
            return null;
        }
        $id = 'objectguid' === strtolower($connection->idAttribute()) ? ActiveDirectory::guid($rawId) : (mb_check_encoding($rawId, 'UTF-8') ? strtolower(trim($rawId)) : null);
        if (null === $id || '' === $id || \strlen($id) > 64) {
            return null;
        }
        $usable = !$connection->isActiveDirectory()
            || ActiveDirectory::isUsable($entry->first('userAccountControl'), $entry->first('accountExpires'), $this->clock->now());
        $displayName = $entry->first($connection->displayNameAttribute()) ?? $entry->first('cn') ?? $login;

        return new DirectoryUser($entry->dn, new DirectoryIdentity($id, $login, $displayName, $entry->first($connection->emailAttribute())), $usable);
    }
}
