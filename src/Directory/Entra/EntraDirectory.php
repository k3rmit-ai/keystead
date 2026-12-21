<?php

declare(strict_types=1);

namespace Keystead\Directory\Entra;

use Keystead\Directory\DirectoryUser;
use Keystead\Directory\Domain\DirectoryGroup;
use Keystead\Directory\Domain\EntraConnection;
use Keystead\Identity\Directory\DirectoryIdentity;
use Keystead\Identity\Directory\DirectoryUnavailable;

/**
 * What Microsoft Graph says about people (ADR 0026), with the app's own
 * permissions (User.Read.All, GroupMember.Read.All).
 */
final readonly class EntraDirectory
{
    private const string GUID = '/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/D';
    private const string USER_FIELDS = 'id,userPrincipalName,displayName,mail,accountEnabled';
    /** Guards against endless next links: 1000 pages of 999, 30 minutes. */
    private const int MAX_PAGES = 1000;
    private const int MAX_SECONDS = 1800;

    public function __construct(private EntraClient $client)
    {
    }

    /**
     * Whether the person still exists and may sign in.
     *
     * @throws DirectoryUnavailable
     */
    public function isEnabled(EntraConnection $connection, string $objectId): bool
    {
        $objectId = strtolower($objectId);
        if (1 !== preg_match(self::GUID, $objectId)) {
            return false;
        }
        $user = $this->client->graph($connection, 'GET', 'users/'.$objectId.'?$select=id,accountEnabled', missingOk: true);
        if ([] !== $user && !\is_bool($user['accountEnabled'] ?? null)) {
            throw new DirectoryUnavailable('Graph did not report whether the account is enabled.');
        }

        return \is_string($user['id'] ?? null) && strtolower($user['id']) === $objectId && true === ($user['accountEnabled'] ?? null);
    }

    /**
     * Ids of every group the person belongs to, directly or through other
     * groups (getMemberGroups resolves nesting).
     *
     * @return list<string>
     *
     * @throws DirectoryUnavailable
     */
    public function groupsOf(EntraConnection $connection, string $objectId): array
    {
        if (1 !== preg_match(self::GUID, $objectId)) {
            return [];
        }
        $result = $this->client->graph($connection, 'POST', 'users/'.$objectId.'/getMemberGroups', ['securityEnabledOnly' => false]);
        $ids = [];
        foreach (\is_array($result['value'] ?? null) ? $result['value'] : [] as $id) {
            if (\is_string($id) && 1 === preg_match(self::GUID, strtolower($id))) {
                $ids[strtolower($id)] = true;
            }
        }

        return array_keys($ids);
    }

    /**
     * Checks the credential and the Graph permission with one small request.
     *
     * @throws DirectoryUnavailable
     */
    public function test(EntraConnection $connection): int
    {
        $users = $this->client->graph($connection, 'GET', 'users?$top=1&$select=id');

        return \is_array($users['value'] ?? null) ? \count($users['value']) : 0;
    }

    /**
     * Every user of the Entra tenant, page by page.
     *
     * @return \Generator<int, DirectoryUser>
     *
     * @throws DirectoryUnavailable
     */
    public function users(EntraConnection $connection): \Generator
    {
        foreach ($this->pages($connection, 'users?$select='.self::USER_FIELDS.'&$top=999') as $entry) {
            // Strict: an entry Keystead cannot read would look like a leaver.
            if (!\is_bool($entry['accountEnabled'] ?? null)) {
                throw new DirectoryUnavailable('Graph did not report whether accounts are enabled; the app needs User.Read.All.');
            }
            yield self::user($entry) ?? throw new DirectoryUnavailable('Graph reported a user without a valid object id.');
        }
    }

    /**
     * One user by object id or user principal name.
     *
     * @throws DirectoryUnavailable
     */
    public function findUser(EntraConnection $connection, string $idOrUpn): ?DirectoryUser
    {
        $idOrUpn = trim($idOrUpn);
        if ('' === $idOrUpn || \strlen($idOrUpn) > 256 || 1 === preg_match('/[\/\\?#\x00-\x1F]/', $idOrUpn)) {
            return null;
        }

        return self::user($this->client->graph($connection, 'GET', 'users/'.rawurlencode($idOrUpn).'?$select='.self::USER_FIELDS, missingOk: true));
    }

    /**
     * @throws DirectoryUnavailable
     */
    public function group(EntraConnection $connection, string $id): ?DirectoryGroup
    {
        if (1 !== preg_match(self::GUID, $id)) {
            return null;
        }

        return self::groupOf($this->client->graph($connection, 'GET', 'groups/'.$id.'?$select=id,displayName', missingOk: true));
    }

    /**
     * Groups whose display name starts with $query (all with an empty
     * query), sorted by name.
     *
     * @return list<DirectoryGroup>
     *
     * @throws DirectoryUnavailable
     */
    public function searchGroups(EntraConnection $connection, string $query, int $limit = 50): array
    {
        $query = trim($query);
        $path = 'groups?$select=id,displayName&$top='.max(1, min(999, $limit));
        if ('' !== $query) {
            $path .= '&$filter='.rawurlencode(\sprintf("startswith(displayName,'%s')", str_replace("'", "''", mb_substr($query, 0, 120))));
        }
        $groups = [];
        $found = $this->client->graph($connection, 'GET', $path)['value'] ?? null;
        foreach (\is_array($found) ? $found : [] as $entry) {
            $group = \is_array($entry) ? self::groupOf($entry) : null;
            if (null !== $group) {
                $groups[] = $group;
            }
        }
        usort($groups, static fn (DirectoryGroup $a, DirectoryGroup $b): int => strcasecmp($a->name, $b->name));

        return $groups;
    }

    /**
     * The one group with exactly this display name, or null.
     *
     * @throws DirectoryUnavailable
     */
    public function findGroupByName(EntraConnection $connection, string $name): ?DirectoryGroup
    {
        $filter = rawurlencode(\sprintf("displayName eq '%s'", str_replace("'", "''", mb_substr(trim($name), 0, 256))));
        $found = $this->client->graph($connection, 'GET', 'groups?$select=id,displayName&$top=2&$filter='.$filter)['value'] ?? [];
        if (!\is_array($found) || 1 !== \count($found) || !\is_array($found[0] ?? null)) {
            return null;
        }

        return self::groupOf($found[0]);
    }

    /**
     * Object ids of the group's users, directly or through nested groups;
     * null when the group no longer exists.
     *
     * @return ?list<string>
     *
     * @throws DirectoryUnavailable
     */
    public function members(EntraConnection $connection, string $groupId): ?array
    {
        if (null === $this->group($connection, $groupId)) {
            return null;
        }
        $ids = [];
        foreach ($this->pages($connection, 'groups/'.$groupId.'/transitiveMembers/microsoft.graph.user?$select=id&$top=999') as $entry) {
            $id = \is_string($entry['id'] ?? null) ? strtolower($entry['id']) : null;
            if (null === $id || 1 !== preg_match(self::GUID, $id)) {
                throw new DirectoryUnavailable('Graph reported a group member without a valid object id.');
            }
            $ids[$id] = true;
        }

        return array_keys($ids);
    }

    /**
     * @return \Generator<int, array<array-key, mixed>>
     *
     * @throws DirectoryUnavailable
     */
    private function pages(EntraConnection $connection, string $path): \Generator
    {
        $next = $path;
        $seen = [];
        $started = hrtime(true);
        for ($page = 0; null !== $next; ++$page) {
            if ($page >= self::MAX_PAGES || isset($seen[$next]) || (hrtime(true) - $started) / 1e9 > self::MAX_SECONDS) {
                throw new DirectoryUnavailable('Graph paging did not end (too many pages, a repeated link or too long).');
            }
            $seen[$next] = true;
            $result = $this->client->graph($connection, 'GET', $next);
            $values = $result['value'] ?? null;
            if (!\is_array($values)) {
                throw new DirectoryUnavailable('Graph sent a page without a value list.');
            }
            foreach ($values as $entry) {
                if (!\is_array($entry)) {
                    throw new DirectoryUnavailable('Graph sent an unreadable entry.');
                }
                yield $entry;
            }
            $link = $result['@odata.nextLink'] ?? null;
            $next = \is_string($link) && '' !== $link ? $link : null;
        }
    }

    /**
     * @param array<array-key, mixed> $entry
     */
    private static function user(array $entry): ?DirectoryUser
    {
        $id = \is_string($entry['id'] ?? null) ? strtolower($entry['id']) : null;
        if (null === $id || 1 !== preg_match(self::GUID, $id)) {
            return null;
        }
        $upn = self::text($entry['userPrincipalName'] ?? null) ?? $id;
        $mail = self::text($entry['mail'] ?? null) ?? (str_contains($upn, '@') ? $upn : null);

        return new DirectoryUser('entra:'.$id, new DirectoryIdentity($id, $upn, self::text($entry['displayName'] ?? null) ?? $upn, $mail), true === ($entry['accountEnabled'] ?? null));
    }

    /**
     * @param array<array-key, mixed> $entry
     */
    private static function groupOf(array $entry): ?DirectoryGroup
    {
        $id = \is_string($entry['id'] ?? null) ? strtolower($entry['id']) : null;
        if (null === $id || 1 !== preg_match(self::GUID, $id)) {
            return null;
        }

        return new DirectoryGroup($id, 'entra:'.$id, self::text($entry['displayName'] ?? null) ?? $id);
    }

    private static function text(mixed $value): ?string
    {
        if (!\is_string($value)) {
            return null;
        }
        $value = trim($value);

        return '' === $value || !mb_check_encoding($value, 'UTF-8') ? null : mb_substr($value, 0, 254);
    }
}
