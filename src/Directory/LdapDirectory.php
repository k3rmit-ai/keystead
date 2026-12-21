<?php

declare(strict_types=1);

namespace Keystead\Directory;

use Keystead\Audit\Actor;
use Keystead\Audit\AuditTrail;
use Keystead\Directory\Domain\DirectoryConnection;
use Keystead\Directory\Ldap\LdapClient;
use Keystead\Identity\Directory\DirectoryAuthenticator;
use Keystead\Identity\Directory\DirectoryIdentity;
use Keystead\Identity\Directory\DirectoryUnavailable;
use Keystead\Tenancy\Domain\AuthSource;
use Psr\Cache\CacheItemPoolInterface;
use Symfony\Component\DependencyInjection\Attribute\Autowire;

/**
 * Directory sign-in for Active Directory and generic LDAP (ADR 0024):
 *
 * 1. connect (encrypted, certificate verified, servers in order) and bind
 *    the service account;
 * 2. find exactly one user by the login attribute below the base DN, with
 *    the name escaped against LDAP injection;
 * 3. refuse accounts Active Directory reports disabled, locked or expired;
 * 4. bind as the user with the password (never an empty one);
 * 5. read the user's groups for the mapped directory groups (ADR 0025).
 */
final readonly class LdapDirectory implements DirectoryAuthenticator
{
    /** After a failure the directory is not asked again for this long. */
    public const int PAUSE_SECONDS = 30;

    public function __construct(
        private DirectoryConnections $connections,
        private DirectoryEntries $entries,
        private DirectoryGroups $groups,
        private DirectoryMappings $mappings,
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

            if (!$client->checkPassword($user->dn, $password)) {
                return null;
            }

            return $this->withAssignment($client, $connection, $user);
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
     * The identity with what the mapped directory groups give. When the
     * groups cannot be read, role and groups stay as they are (the next
     * synchronisation catches up); the password was right, so the sign-in
     * goes on.
     */
    private function withAssignment(LdapClient $client, DirectoryConnection $connection, DirectoryUser $user): DirectoryIdentity
    {
        $mappings = $this->mappings->all();
        $identity = $user->identity;
        try {
            $groupIds = [] === $mappings ? [] : $this->groups->groupsOf($client, $connection, $user);
        } catch (DirectoryUnavailable) {
            return $identity;
        }

        return new DirectoryIdentity($identity->externalId, $identity->username, $identity->displayName, $identity->email, DirectoryMappings::assignment($mappings, $groupIds));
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
        $entries = iterator_to_array($client->search($connection->baseDn(), $filter, $this->entries->userAttributes($connection), 2, 2), false);
        if (1 !== \count($entries)) {
            return null;
        }

        return $this->entries->user($entries[0], $connection);
    }
}
