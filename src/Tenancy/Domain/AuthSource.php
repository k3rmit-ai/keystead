<?php

declare(strict_types=1);

namespace Keystead\Tenancy\Domain;

/**
 * Where a tenant's users sign in: purely local accounts in Keystead, or one
 * directory (on-premises Active Directory, generic LDAP, Microsoft Entra ID).
 * See docs/adr/0022-sign-in-source-per-tenant.md.
 */
enum AuthSource: string
{
    case Local = 'local';
    case ActiveDirectory = 'active_directory';
    case Ldap = 'ldap';
    case Entra = 'entra';

    public function isDirectory(): bool
    {
        return self::Local !== $this;
    }
}
