<?php

declare(strict_types=1);

namespace Keystead\Update\Archive;

final readonly class ArchiveLimits
{
    public function __construct(
        public int $maxEntries = 200_000,
        public int $maxTotalBytes = 1_073_741_824,
    ) {
    }
}
