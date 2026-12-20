<?php

declare(strict_types=1);

namespace Keystead\Access;

use Keystead\Tenancy\Domain\TenantId;

/**
 * What the resolver needs to know about an item or folder: its tenant, its
 * personal owner (if it lies in a personal tree) and the ACL entries of
 * every level, nearest first (the item, then its folder, then each
 * ancestor up to the top).
 */
final readonly class AclPath
{
    /**
     * @param list<list<AclEntry>> $levels nearest first
     */
    public function __construct(
        public TenantId $tenantId,
        public ?string $personalOwnerId,
        public array $levels,
    ) {
    }
}
