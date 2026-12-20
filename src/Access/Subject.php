<?php

declare(strict_types=1);

namespace Keystead\Access;

use Keystead\Tenancy\Domain\TenantId;

/**
 * The user a decision is made for, with everything the resolver needs.
 */
final readonly class Subject
{
    /**
     * @param list<string> $groupIds groups the user belongs to now
     */
    public function __construct(
        public TenantId $tenantId,
        public string $userId,
        public array $groupIds,
        public bool $active,
        public bool $readOnly,
        public bool $administratorWithVisibility,
    ) {
    }
}
