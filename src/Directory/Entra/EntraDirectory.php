<?php

declare(strict_types=1);

namespace Keystead\Directory\Entra;

use Keystead\Directory\Domain\EntraConnection;
use Keystead\Identity\Directory\DirectoryUnavailable;

/**
 * What Microsoft Graph says about people (ADR 0026), with the app's own
 * permissions (User.Read.All, GroupMember.Read.All).
 */
final readonly class EntraDirectory
{
    private const string GUID = '/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/D';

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
        if (1 !== preg_match(self::GUID, $objectId)) {
            return false;
        }
        $user = $this->client->graph($connection, 'GET', 'users/'.$objectId.'?$select=id,accountEnabled', missingOk: true);

        return ($user['id'] ?? null) === $objectId && true === ($user['accountEnabled'] ?? null);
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
}
