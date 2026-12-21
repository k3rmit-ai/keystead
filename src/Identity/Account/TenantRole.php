<?php

declare(strict_types=1);

namespace Keystead\Identity\Account;

/**
 * Role of a user inside one tenant. Permissions on folders and items come
 * from groups and ACLs (milestone 0.3); this is the account's base role.
 */
enum TenantRole: string
{
    case TenantAdmin = 'tenant_admin';
    case Manager = 'manager';
    case User = 'user';
    case ReadOnly = 'read_only';

    /**
     * @return list<string> Symfony security roles
     */
    public function securityRoles(): array
    {
        return match ($this) {
            self::TenantAdmin => ['ROLE_TENANT_USER', 'ROLE_TENANT_ADMIN'],
            self::Manager => ['ROLE_TENANT_USER', 'ROLE_TENANT_MANAGER'],
            self::User => ['ROLE_TENANT_USER'],
            self::ReadOnly => ['ROLE_TENANT_USER', 'ROLE_TENANT_READ_ONLY'],
        };
    }

    /**
     * How much the role may do, for comparing roles: read-only 0 up to
     * tenant administrator 3.
     */
    public function rank(): int
    {
        return match ($this) {
            self::ReadOnly => 0,
            self::User => 1,
            self::Manager => 2,
            self::TenantAdmin => 3,
        };
    }

    /** Accounts that can change settings or other accounts must use a second factor. */
    public function requiresSecondFactor(): bool
    {
        return self::TenantAdmin === $this;
    }
}
