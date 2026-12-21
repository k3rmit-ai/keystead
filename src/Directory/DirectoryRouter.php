<?php

declare(strict_types=1);

namespace Keystead\Directory;

use Keystead\Directory\Entra\EntraConnections;
use Keystead\Directory\Entra\EntraDirectory;
use Keystead\Identity\Directory\DirectoryAuthenticator;
use Keystead\Identity\Directory\DirectoryIdentity;
use Keystead\Identity\Directory\DirectoryUnavailable;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\AuthSource;
use Keystead\Tenancy\TenantRepository;

/**
 * The Identity module's directory port for the current tenant: Active
 * Directory and LDAP through LdapDirectory, Microsoft Entra ID through
 * Graph, chosen by the tenant's sign-in source.
 */
final readonly class DirectoryRouter implements DirectoryAuthenticator
{
    public function __construct(
        private DirectoryConnections $ldapConnections,
        private LdapDirectory $ldap,
        private EntraConnections $entraConnections,
        private EntraDirectory $entra,
        private TenantRepository $tenants,
        private TenantContext $context,
    ) {
    }

    public function isConfigured(AuthSource $source): bool
    {
        return match ($source) {
            AuthSource::Local => true,
            AuthSource::Entra => null !== $this->entraConnections->current(),
            default => $this->ldapConnections->current()?->type() === $source,
        };
    }

    public function authenticate(string $username, #[\SensitiveParameter] string $password): ?DirectoryIdentity
    {
        $source = $this->source();

        // Entra ID has no password sign-in in Keystead.
        return null !== $source && AuthSource::Entra !== $source && $this->isConfigured($source) ? $this->ldap->authenticate($username, $password) : null;
    }

    public function isStillValid(string $externalId, string $username): ?bool
    {
        $source = $this->source();
        if (null === $source || !$this->isConfigured($source)) {
            return false;
        }
        if (AuthSource::Entra !== $source) {
            return $this->ldap->isStillValid($externalId, $username);
        }
        $connection = $this->entraConnections->current();
        if (null === $connection) {
            return false;
        }
        try {
            return $this->entra->isEnabled($connection, $externalId);
        } catch (DirectoryUnavailable) {
            return null;
        }
    }

    private function source(): ?AuthSource
    {
        $tenant = $this->tenants->find($this->context->current());

        return null !== $tenant && $tenant->signInPolicy()->source->isDirectory() ? $tenant->signInPolicy()->source : null;
    }
}
