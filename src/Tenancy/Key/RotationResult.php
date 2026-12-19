<?php

declare(strict_types=1);

namespace Keystead\Tenancy\Key;

final readonly class RotationResult
{
    /**
     * @param list<int> $deletedVersions
     */
    public function __construct(
        public int $activeVersion,
        public bool $resumed,
        public int $reencrypted,
        public array $deletedVersions,
    ) {
    }
}
