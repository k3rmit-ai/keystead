<?php

declare(strict_types=1);

namespace Keystead\Directory;

use Keystead\Directory\Domain\DirectoryConnection;
use Keystead\Directory\Domain\DirectoryGroup;
use Keystead\Directory\Domain\MembershipLookup;
use Keystead\Directory\Ldap\LdapClient;
use Keystead\Identity\Directory\DirectoryUnavailable;

/**
 * Groups in the directory and who belongs to them (ADR 0025), per
 * MembershipLookup:
 *
 * - Active Directory: LDAP_MATCHING_RULE_IN_CHAIN resolves nested groups
 *   on the server; the primary group (primaryGroupID) counts directly.
 * - member DNs (groupOfNames, groupOfUniqueNames): nested groups are
 *   followed by Keystead, at most MAX_DEPTH levels, cycles ignored.
 * - memberUid (posixGroup): login names, not nested.
 */
final readonly class DirectoryGroups
{
    /** The matching rule in chain (LDAP_MATCHING_RULE_IN_CHAIN). */
    public const string IN_CHAIN = '1.2.840.113556.1.4.1941';
    public const int MAX_DEPTH = 10;
    /** More groups than this per user or per directory is refused rather than half-read. */
    public const int MAX_GROUPS = 20000;
    private const int OR_CHUNK = 50;

    public function __construct(private DirectoryEntries $entries)
    {
    }

    /**
     * Groups whose name contains $query (all with an empty query), sorted by name.
     *
     * @return list<DirectoryGroup>
     *
     * @throws DirectoryUnavailable
     */
    public function search(LdapClient $client, DirectoryConnection $connection, string $query, int $limit = 50): array
    {
        $query = trim($query);
        $filter = '' === $query
            ? $connection->groupFilter()
            : \sprintf('(&%s(%s=*%s*))', $connection->groupFilter(), $connection->groupNameAttribute(), ldap_escape($query, '', \LDAP_ESCAPE_FILTER));
        $groups = [];
        foreach ($client->search($connection->groupBaseDn(), $filter, $this->entries->groupAttributes($connection, false), 500, $limit) as $entry) {
            $group = $this->entries->group($entry, $connection);
            if (null !== $group) {
                $groups[] = $group;
            }
        }
        usort($groups, static fn (DirectoryGroup $a, DirectoryGroup $b): int => strcasecmp($a->name, $b->name));

        return $groups;
    }

    /**
     * The one group with this name, or null when there is none or several.
     *
     * @throws DirectoryUnavailable
     */
    public function findByName(LdapClient $client, DirectoryConnection $connection, string $name): ?DirectoryGroup
    {
        $filter = \sprintf('(&%s(%s=%s))', $connection->groupFilter(), $connection->groupNameAttribute(), ldap_escape(trim($name), '', \LDAP_ESCAPE_FILTER));

        return $this->single($client, $connection, $filter);
    }

    /**
     * @throws DirectoryUnavailable
     */
    public function findById(LdapClient $client, DirectoryConnection $connection, string $id): ?DirectoryGroup
    {
        $idFilter = DirectoryEntries::idFilter($connection, $id);

        return null === $idFilter ? null : $this->single($client, $connection, \sprintf('(&%s%s)', $connection->groupFilter(), $idFilter));
    }

    /**
     * Ids of all groups the user belongs to, directly or (where the lookup
     * supports it) through other groups.
     *
     * @return list<string>
     *
     * @throws DirectoryUnavailable
     */
    public function groupsOf(LdapClient $client, DirectoryConnection $connection, DirectoryUser $user): array
    {
        $escapedDn = ldap_escape($user->dn, '', \LDAP_ESCAPE_FILTER);

        return match ($connection->membershipLookup()) {
            MembershipLookup::ActiveDirectory => $this->ids($client, $connection, \sprintf(
                '(&%s(|(member:%s:=%s)%s))',
                $connection->groupFilter(),
                self::IN_CHAIN,
                $escapedDn,
                null === $user->primaryGroupSid ? '' : '(objectSid='.ActiveDirectory::filterBytes($user->primaryGroupSid).')',
            )),
            MembershipLookup::MemberUid => $this->ids($client, $connection, \sprintf(
                '(&%s(%s=%s))',
                $connection->groupFilter(),
                $connection->memberAttribute(),
                ldap_escape($user->identity->username, '', \LDAP_ESCAPE_FILTER),
            )),
            MembershipLookup::MemberDn => $this->nestedGroupsOf($client, $connection, $user->dn),
        };
    }

    /**
     * Members of one group, as the keys of the users index they match:
     * normalised DNs (member DNs, Active Directory) or lower-case login
     * names (memberUid). Active Directory returns user ids instead (see
     * MembersOf::$byId).
     *
     * @param ?array<string, list<string>> $allGroups member DNs per group DN (normalised); see allGroups()
     *
     * @throws DirectoryUnavailable
     */
    public function membersOf(LdapClient $client, DirectoryConnection $connection, DirectoryGroup $group, ?array $allGroups = null): MembersOf
    {
        switch ($connection->membershipLookup()) {
            case MembershipLookup::ActiveDirectory:
                $sid = $this->objectSid($client, $connection, $group);
                $rid = null === $sid ? null : ActiveDirectory::rid($sid);
                $filter = \sprintf(
                    '(&%s(|(memberOf:%s:=%s)%s))',
                    $connection->userFilter(),
                    self::IN_CHAIN,
                    ldap_escape($group->dn, '', \LDAP_ESCAPE_FILTER),
                    null === $rid ? '' : '(primaryGroupID='.$rid.')',
                );
                $ids = [];
                foreach ($client->search($connection->baseDn(), $filter, [$connection->idAttribute()], complete: true) as $entry) {
                    $id = DirectoryEntries::id($entry, $connection);
                    if (null !== $id) {
                        $ids[] = $id;
                    }
                }

                return new MembersOf($ids, []);

            case MembershipLookup::MemberUid:
                $logins = [];
                foreach ($this->entryOf($client, $connection, $group, [$connection->memberAttribute()]) as $value) {
                    if (mb_check_encoding($value, 'UTF-8')) {
                        $logins[] = mb_strtolower(trim($value));
                    }
                }

                return new MembersOf([], $logins);

            case MembershipLookup::MemberDn:
                $allGroups ??= $this->allGroups($client, $connection);
                $seen = [];
                /** @var array<string, true> $members */
                $members = [];
                $queue = [[DirectoryEntries::normalizeDn($group->dn), 0]];
                while ([] !== $queue) {
                    [$dn, $depth] = array_shift($queue);
                    if (isset($seen[$dn]) || !isset($allGroups[$dn]) || $depth > self::MAX_DEPTH) {
                        continue;
                    }
                    $seen[$dn] = true;
                    foreach ($allGroups[$dn] as $member) {
                        if (isset($allGroups[$member])) {
                            if (!isset($seen[$member])) {
                                $queue[] = [$member, $depth + 1];
                            }
                        } else {
                            $members[$member] = true;
                        }
                    }
                }

                return new MembersOf([], array_map(strval(...), array_keys($members)));
        }
    }

    /**
     * Every group below the group base with its member DNs (normalised),
     * for following nested groups without one search per group.
     *
     * @return array<string, list<string>>
     *
     * @throws DirectoryUnavailable
     */
    public function allGroups(LdapClient $client, DirectoryConnection $connection): array
    {
        $groups = [];
        foreach ($client->search($connection->groupBaseDn(), $connection->groupFilter(), ['cn', $connection->memberAttribute()], complete: true) as $entry) {
            if (\count($groups) >= self::MAX_GROUPS) {
                throw new DirectoryUnavailable(\sprintf('The directory has more than %d groups below the group base DN; narrow it down.', self::MAX_GROUPS));
            }
            $groups[DirectoryEntries::normalizeDn($entry->dn)] = array_map(DirectoryEntries::normalizeDn(...), $entry->all($connection->memberAttribute()));
        }

        return $groups;
    }

    /**
     * Groups that list $dn as a member, then the groups that list those,
     * level by level.
     *
     * @return list<string>
     *
     * @throws DirectoryUnavailable
     */
    private function nestedGroupsOf(LdapClient $client, DirectoryConnection $connection, string $dn): array
    {
        $found = [];
        $seen = [DirectoryEntries::normalizeDn($dn) => true];
        $level = [$dn];
        for ($depth = 0; $depth <= self::MAX_DEPTH && [] !== $level; ++$depth) {
            $next = [];
            foreach (array_chunk($level, self::OR_CHUNK) as $chunk) {
                $any = implode('', array_map(static fn (string $member): string => \sprintf('(%s=%s)', $connection->memberAttribute(), ldap_escape($member, '', \LDAP_ESCAPE_FILTER)), $chunk));
                $filter = \sprintf('(&%s(|%s))', $connection->groupFilter(), $any);
                foreach ($client->search($connection->groupBaseDn(), $filter, $this->entries->groupAttributes($connection, false), complete: true) as $entry) {
                    $group = $this->entries->group($entry, $connection);
                    $key = DirectoryEntries::normalizeDn($entry->dn);
                    if (null === $group || isset($seen[$key])) {
                        continue;
                    }
                    $seen[$key] = true;
                    $found[$group->id] = true;
                    $next[] = $group->dn;
                    if (\count($found) > self::MAX_GROUPS) {
                        throw new DirectoryUnavailable('The user belongs to too many groups.');
                    }
                }
            }
            $level = $next;
        }

        return array_keys($found);
    }

    /**
     * @return list<string>
     *
     * @throws DirectoryUnavailable
     */
    private function ids(LdapClient $client, DirectoryConnection $connection, string $filter): array
    {
        $ids = [];
        foreach ($client->search($connection->groupBaseDn(), $filter, [$connection->idAttribute()], complete: true) as $entry) {
            $id = DirectoryEntries::id($entry, $connection);
            if (null !== $id) {
                $ids[$id] = true;
            }
            if (\count($ids) > self::MAX_GROUPS) {
                throw new DirectoryUnavailable('The user belongs to too many groups.');
            }
        }

        return array_map(strval(...), array_keys($ids));
    }

    /**
     * @throws DirectoryUnavailable
     */
    private function single(LdapClient $client, DirectoryConnection $connection, string $filter): ?DirectoryGroup
    {
        $entries = iterator_to_array($client->search($connection->groupBaseDn(), $filter, $this->entries->groupAttributes($connection, false), 2, 2), false);

        return 1 === \count($entries) ? $this->entries->group($entries[0], $connection) : null;
    }

    /**
     * @param list<string> $attributes
     *
     * @return list<string> the values of the first attribute
     *
     * @throws DirectoryUnavailable
     */
    private function entryOf(LdapClient $client, DirectoryConnection $connection, DirectoryGroup $group, array $attributes): array
    {
        $idFilter = DirectoryEntries::idFilter($connection, $group->id) ?? throw new DirectoryUnavailable('The group id cannot be searched for.');
        $attribute = $attributes[0] ?? throw new \LogicException('No attribute to read.');
        foreach ($client->search($connection->groupBaseDn(), \sprintf('(&%s%s)', $connection->groupFilter(), $idFilter), $attributes, 2, 1) as $entry) {
            return $entry->all($attribute);
        }

        throw new DirectoryUnavailable('The group is no longer in the directory.');
    }

    /**
     * @throws DirectoryUnavailable
     */
    private function objectSid(LdapClient $client, DirectoryConnection $connection, DirectoryGroup $group): ?string
    {
        $values = $this->entryOf($client, $connection, $group, ['objectSid']);

        return 1 === \count($values) ? $values[0] : null;
    }
}
