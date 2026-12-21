<?php

declare(strict_types=1);

namespace Keystead\Directory\Sync;

use Keystead\Directory\DirectoryEntries;
use Keystead\Directory\DirectoryGroups;
use Keystead\Directory\DirectoryMappings;
use Keystead\Directory\DirectoryUser;
use Keystead\Directory\Domain\DirectoryConnection;
use Keystead\Directory\Domain\MembershipLookup;
use Keystead\Directory\Ldap\LdapClient;
use Keystead\Directory\LdapDirectory;
use Keystead\Identity\Directory\DirectoryUnavailable;

/**
 * The state of an Active Directory or LDAP directory for the
 * synchronisation (ADR 0025): complete results only.
 */
final readonly class LdapSyncReader
{
    public function __construct(
        private LdapDirectory $directory,
        private DirectoryEntries $entries,
        private DirectoryGroups $groups,
        private DirectoryMappings $mappings,
    ) {
    }

    /**
     * Reads every user and the members of every mapped group.
     *
     * @throws DirectoryUnavailable
     */
    public function read(DirectoryConnection $connection): SyncSnapshot
    {
        $client = $this->directory->open($connection);
        try {
            [$users, $ambiguous, $byKey] = $this->users($client, $connection);
            $mappings = $this->mappings->all();
            $memberOf = [];
            $missing = [];
            $followed = [];
            $allGroups = null;
            foreach ($mappings as $mapping) {
                $group = $this->groups->findById($client, $connection, $mapping->directoryGroupId());
                if (null === $group) {
                    $missing[] = $mapping->directoryGroupName();
                    continue;
                }
                if (MembershipLookup::MemberDn === $connection->membershipLookup()) {
                    $allGroups ??= $this->groups->allGroups($client, $connection);
                }
                $members = $this->groups->membersOf($client, $connection, $group, $allGroups);
                if ([] === $members->ids && [] === $members->keys) {
                    // Read as empty: more often a missing read right or a
                    // mistake than intended; treated like a missing group.
                    $missing[] = $mapping->directoryGroupName();
                    continue;
                }
                foreach ($members->ids as $id) {
                    $memberOf[$id][] = $mapping->directoryGroupId();
                }
                foreach ($members->keys as $key) {
                    if (isset($byKey[$key])) {
                        $memberOf[$byKey[$key]][] = $mapping->directoryGroupId();
                    }
                }
                $followed[] = [$mapping, $group];
            }
        } finally {
            $client->close();
        }

        return new SyncSnapshot($users, $ambiguous, $mappings, $memberOf, $missing, $followed);
    }

    /**
     * Every user below the base DN, by stable id; ids that occur twice are
     * left alone (neither changed nor offboarded).
     *
     * @return array{array<string, DirectoryUser>, array<string, true>, array<string, string>} users, ambiguous ids, user id per normalised DN or lower-case login
     *
     * @throws DirectoryUnavailable
     */
    private function users(LdapClient $client, DirectoryConnection $connection): array
    {
        $users = [];
        $ambiguous = [];
        foreach ($client->search($connection->baseDn(), $connection->userFilter(), $this->entries->userAttributes($connection), complete: true) as $entry) {
            $user = $this->entries->user($entry, $connection);
            if (null === $user) {
                continue;
            }
            $id = $user->identity->externalId;
            if (isset($users[$id]) || isset($ambiguous[$id])) {
                $ambiguous[$id] = true;
                unset($users[$id]);
                continue;
            }
            $users[$id] = $user;
        }
        $byKey = [];
        $collisions = [];
        foreach ($users as $id => $user) {
            $key = MembershipLookup::MemberUid === $connection->membershipLookup() ? mb_strtolower($user->identity->username) : DirectoryEntries::normalizeDn($user->dn);
            if (isset($byKey[$key])) {
                // Two people behind one login name: nobody gets its memberships.
                $collisions[$key] = true;
            }
            $byKey[$key] = $id;
        }
        $byKey = array_diff_key($byKey, $collisions);

        return [$users, $ambiguous, $byKey];
    }
}
