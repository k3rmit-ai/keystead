<?php

declare(strict_types=1);

namespace Keystead\Directory;

use Keystead\Audit\Actor;
use Keystead\Audit\AuditTrail;
use Keystead\Directory\Domain\DirectoryConnection;
use Keystead\Directory\Domain\DirectoryGroup;
use Keystead\Directory\Domain\DirectoryGroupMapping;
use Keystead\Directory\Domain\EntraConnection;
use Keystead\Directory\Entra\EntraConnections;
use Keystead\Directory\Entra\EntraDirectory;
use Keystead\Identity\Directory\DirectoryUnavailable;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\AuthSource;
use Keystead\Tenancy\TenantRepository;

/**
 * Read-only looks into the current tenant's directory for administrators
 * (ADR 0025, 0026): is it reachable, which groups are there, who is a person
 * and what would they get. Works with Active Directory and LDAP, and with
 * Microsoft Entra ID through Graph. Creates and changes nothing in
 * Keystead; a password check (LDAP only) is audited.
 */
final readonly class DirectoryInspector
{
    public function __construct(
        private DirectoryConnections $connections,
        private LdapDirectory $directory,
        private DirectoryGroups $groups,
        private EntraConnections $entraConnections,
        private EntraDirectory $entra,
        private DirectoryMappings $mappings,
        private TenantRepository $tenants,
        private TenantContext $context,
        private AuditTrail $trail,
    ) {
    }

    /**
     * The directory the page and commands work with: the one the tenant
     * signs in through, otherwise whichever is configured (LDAP first).
     */
    public function connection(): DirectoryConnection|EntraConnection|null
    {
        $ldap = $this->connections->current();
        $entra = $this->entraConnections->current();
        $source = $this->tenants->find($this->context->current())?->signInPolicy()->source;
        if (AuthSource::Entra === $source && null !== $entra) {
            return $entra;
        }

        return $ldap ?? $entra;
    }

    /**
     * @return string what answered: the directory server, or Microsoft Graph
     *
     * @throws DirectoryUnavailable
     */
    public function testConnection(): string
    {
        $connection = $this->required();
        if ($connection instanceof EntraConnection) {
            $this->entra->test($connection);

            return $connection->cloud()->graphHost();
        }
        $client = $this->directory->open($connection);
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
        $connection = $this->required();
        if ($connection instanceof EntraConnection) {
            return $this->entra->searchGroups($connection, $query, $limit);
        }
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
        $connection = $this->required();
        if ($connection instanceof EntraConnection) {
            return $this->entra->group($connection, strtolower(trim($id)));
        }
        $client = $this->directory->open($connection);
        try {
            return $this->groups->findById($client, $connection, $id);
        } finally {
            $client->close();
        }
    }

    /**
     * The one group with this name, or null when there is none or several.
     *
     * @throws DirectoryUnavailable
     */
    public function findGroupByName(string $name): ?DirectoryGroup
    {
        $connection = $this->required();
        if ($connection instanceof EntraConnection) {
            return $this->entra->findGroupByName($connection, $name);
        }
        $client = $this->directory->open($connection);
        try {
            return $this->groups->findByName($client, $connection, $name);
        } finally {
            $client->close();
        }
    }

    /**
     * Looks the person up and previews role and mirrored groups; with a
     * password (LDAP only) also checks it, audited as directory.test_sign_in.
     *
     * @param string $username sign-in name; for Entra ID the user principal name or object id
     *
     * @return ?UserPreview null when no single user has this name
     *
     * @throws DirectoryUnavailable
     * @throws \InvalidArgumentException for a password with Entra ID
     */
    public function previewUser(string $username, #[\SensitiveParameter] ?string $password, Actor $actor): ?UserPreview
    {
        $username = trim($username);
        if ('' === $username || mb_strlen($username) > 256) {
            return null;
        }
        $connection = $this->required();
        $mappings = $this->mappings->all();
        if ($connection instanceof EntraConnection) {
            if (null !== $password) {
                throw new \InvalidArgumentException('Entra ID passwords are checked by Microsoft only.');
            }
            $user = $this->entra->findUser($connection, $username);
            if (null === $user) {
                return null;
            }

            return $this->preview($user, $this->entra->groupsOf($connection, $user->identity->externalId), $mappings, null);
        }

        $client = $this->directory->open($connection);
        try {
            $user = $this->directory->find($client, $connection, $username);
            if (null === $user) {
                return null;
            }
            $ids = $this->groups->groupsOf($client, $connection, $user);
            $passwordAccepted = null;
            if (null !== $password) {
                $passwordAccepted = $user->usable && '' !== $password && $client->checkPassword($user->dn, $password);
                $this->trail->recordTenantEvent('directory.test_sign_in', $actor, ['username' => $user->identity->username, 'succeeded' => $passwordAccepted]);
            }

            return $this->preview($user, $ids, $mappings, $passwordAccepted);
        } finally {
            $client->close();
        }
    }

    /**
     * @param list<string>                $ids
     * @param list<DirectoryGroupMapping> $mappings
     */
    private function preview(DirectoryUser $user, array $ids, array $mappings, ?bool $passwordAccepted): UserPreview
    {
        $mapped = [];
        foreach ($mappings as $mapping) {
            if (\in_array($mapping->directoryGroupId(), $ids, true)) {
                $mapped[] = $mapping->directoryGroupName();
            }
        }

        return new UserPreview($user, \count($ids), $mapped, DirectoryMappings::assignment($mappings, $ids), $passwordAccepted);
    }

    /**
     * @throws DirectoryUnavailable
     */
    private function required(): DirectoryConnection|EntraConnection
    {
        return $this->connection() ?? throw new DirectoryUnavailable('The tenant has no directory connection.');
    }
}
