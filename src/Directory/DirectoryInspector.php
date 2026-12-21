<?php

declare(strict_types=1);

namespace Keystead\Directory;

use Keystead\Audit\Actor;
use Keystead\Audit\AuditTrail;
use Keystead\Directory\Domain\DirectoryGroup;
use Keystead\Identity\Directory\DirectoryUnavailable;

/**
 * Read-only looks into the current tenant's directory for administrators
 * (ADR 0025): is it reachable, which groups are there, who is a person and
 * what would they get. Creates and changes nothing in Keystead; a password
 * check is audited.
 */
final readonly class DirectoryInspector
{
    public function __construct(
        private DirectoryConnections $connections,
        private LdapDirectory $directory,
        private DirectoryGroups $groups,
        private DirectoryMappings $mappings,
        private AuditTrail $trail,
    ) {
    }

    /**
     * @return string the server that answered and accepted the service account
     *
     * @throws DirectoryUnavailable
     */
    public function testConnection(): string
    {
        $client = $this->directory->open($this->connection());
        try {
            return $client->server;
        } finally {
            $client->close();
        }
    }

    /**
     * @return list<DirectoryGroup>
     *
     * @throws DirectoryUnavailable
     */
    public function searchGroups(string $query, int $limit = 50): array
    {
        $connection = $this->connection();
        $client = $this->directory->open($connection);
        try {
            return $this->groups->search($client, $connection, $query, $limit);
        } finally {
            $client->close();
        }
    }

    /**
     * @throws DirectoryUnavailable
     */
    public function findGroup(string $id): ?DirectoryGroup
    {
        $connection = $this->connection();
        $client = $this->directory->open($connection);
        try {
            return $this->groups->findById($client, $connection, $id);
        } finally {
            $client->close();
        }
    }

    /**
     * Looks the person up and previews role and mirrored groups; with a
     * password also checks it (audited as directory.test_sign_in).
     *
     * @return ?UserPreview null when no single user has this sign-in name
     *
     * @throws DirectoryUnavailable
     */
    public function previewUser(string $username, #[\SensitiveParameter] ?string $password, Actor $actor): ?UserPreview
    {
        $username = trim($username);
        if ('' === $username || mb_strlen($username) > 256) {
            return null;
        }
        $connection = $this->connection();
        $client = $this->directory->open($connection);
        try {
            $user = $this->directory->find($client, $connection, $username);
            if (null === $user) {
                return null;
            }
            $ids = $this->groups->groupsOf($client, $connection, $user);
            $mappings = $this->mappings->all();
            $mapped = [];
            foreach ($mappings as $mapping) {
                if (\in_array($mapping->directoryGroupId(), $ids, true)) {
                    $mapped[] = $mapping->directoryGroupName();
                }
            }
            $passwordAccepted = null;
            if (null !== $password) {
                $passwordAccepted = $user->usable && '' !== $password && $client->checkPassword($user->dn, $password);
                $this->trail->recordTenantEvent('directory.test_sign_in', $actor, ['username' => $user->identity->username, 'succeeded' => $passwordAccepted]);
            }

            return new UserPreview($user, \count($ids), $mapped, DirectoryMappings::assignment($mappings, $ids), $passwordAccepted);
        } finally {
            $client->close();
        }
    }

    /**
     * @throws DirectoryUnavailable
     */
    private function connection(): Domain\DirectoryConnection
    {
        return $this->connections->current() ?? throw new DirectoryUnavailable('The tenant has no directory connection.');
    }
}
