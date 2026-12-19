<?php

declare(strict_types=1);

namespace Keystead\Tenancy\Domain;

/**
 * Whether the tenant's administrators can read every secret of the tenant.
 * Chosen when the tenant is created and changeable only on the server's
 * command line, never through the web interface.
 */
enum AdminVisibility: string
{
    case Allow = 'allow';
    case Deny = 'deny';
}
