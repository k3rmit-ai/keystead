<?php

declare(strict_types=1);

namespace Keystead\Access;

use Keystead\Identity\Principal\PrincipalType;

/**
 * One rule on a folder or item: a user or group gets a level, or is denied
 * (level None).
 */
final readonly class AclEntry
{
    public function __construct(
        public PrincipalType $principalType,
        public string $principalId,
        public Permission $level,
    ) {
    }

    public function isDeny(): bool
    {
        return Permission::None === $this->level;
    }
}
