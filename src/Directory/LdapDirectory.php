<?php

declare(strict_types=1);

namespace Keystead\Directory;

use Keystead\Audit\Actor;
use Keystead\Audit\AuditTrail;
use Keystead\Directory\Domain\DirectoryConnection;
use Keystead\Directory\Ldap\LdapClient;
use Keystead\Directory\Ldap\LdapEntry;
use Keystead\Identity\Directory\DirectoryAuthenticator;
use Keystead\Identity\Directory\DirectoryIdentity;
use Keystead\Identity\Directory\DirectoryUnavailable;
use Keystead\Tenancy\Domain\AuthSource;
use Psr\Cache\CacheItemPoolInterface;
use Psr\Clock\ClockInterface;
use Symfony\Component\DependencyInjection\Attribute\Autowire;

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
    /** After a failure the directory is not asked again for this long. */
    public const int PAUSE_SECONDS = 30;

    public function __construct(
        private DirectoryConnections $connections,
        private ClockInterface $clock,
        private AuditTrail $trail,
        #[Autowire(service: 'cache.app')]
        private CacheItemPoolInterface $cache,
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
        $client = $this->openGuarded($connection);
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

    public function isStillValid(string $externalId, string $username): ?bool
    {
        $connection = $this->connections->current();
        if (null === $connection) {
            return false;
        }
        try {
            $client = $this->openGuarded($connection);
        } catch (DirectoryUnavailable) {
            return null;
        }
        try {
            $user = $this->find($client, $connection, $username);

            return null !== $user && $user->usable && hash_equals($user->identity->externalId, $externalId);
        } catch (DirectoryUnavailable) {
            return null;
        } finally {
            $client->close();
        }
    }

    /**
     * Like open(), but fails at once for PAUSE_SECONDS after a failure, so
     * an unreachable or stalling directory does not tie up every sign-in.
     * The failure is audited once per pause.
     *
     * @throws DirectoryUnavailable
     */
    private function openGuarded(DirectoryConnection $connection): LdapClient
    {
        $pause = $this->cache->getItem('keystead.directory_paused.'.$connection->id());
        if ($pause->isHit()) {
            throw new DirectoryUnavailable('The directory failed moments ago; trying again shortly.');
        }
        try {
            return $this->open($connection);
        } catch (DirectoryUnavailable $e) {
            $this->cache->save($pause->set(true)->expiresAfter(self::PAUSE_SECONDS));
            $reason = mb_substr((string) preg_replace('/[\x00-\x1F\x7F]+/', ' ', $e->getMessage()), 0, 190);
            $this->trail->recordTenantEvent('directory.unavailable', Actor::system('directory'), ['reason' => $reason], 'directory', $connection->id());

            throw $e;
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
        $ids = $entry->all($connection->idAttribute());
        $rawId = 1 === \count($ids) ? $ids[0] : null;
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
