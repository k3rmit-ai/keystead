<?php

declare(strict_types=1);

namespace Keystead\Tenancy\Key;

final readonly class RotationResult
{
    /**
     * @param list<int> $deletedVersions old versions deleted in this run
     * @param list<int> $pendingVersions old versions kept until their grace period is over
     */
    public function __construct(
        public int $activeVersion,
        public bool $resumed,
        public int $reencrypted,
        public array $deletedVersions,
        public array $pendingVersions = [],
        public int $graceSeconds = 0,
    ) {
    }

    public function finished(): bool
    {
        return [] === $this->pendingVersions;
    }
}
