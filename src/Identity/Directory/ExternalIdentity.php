<?php

declare(strict_types=1);

namespace Keystead\Identity\Directory;

use Keystead\Tenancy\Domain\TenantId;

/**
 * A person the external identity provider confirmed, for one tenant.
 */
final readonly class ExternalIdentity
{
    public function __construct(
        public TenantId $tenantId,
        public DirectoryIdentity $identity,
        /** How the person signed in, for the audit log (for example "entra"). */
        public string $method,
    ) {
    }
}
