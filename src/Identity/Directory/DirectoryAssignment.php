<?php

declare(strict_types=1);

namespace Keystead\Identity\Directory;

use Keystead\Identity\Account\TenantRole;

/**
 * What a directory account gets from its directory groups (ADR 0025): a
 * role, when the tenant maps directory groups to roles, and the Keystead
 * groups that mirror the directory groups the person belongs to.
 */
final readonly class DirectoryAssignment
{
    /**
     * @param ?TenantRole  $role     null: roles are not taken from the directory
     * @param list<string> $groupIds ids of the mirroring Keystead groups (GroupSource::Directory)
     */
    public function __construct(
        public ?TenantRole $role,
        public array $groupIds,
    ) {
    }
}
