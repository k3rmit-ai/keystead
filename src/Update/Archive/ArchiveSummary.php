<?php

declare(strict_types=1);

namespace Keystead\Update\Archive;

final readonly class ArchiveSummary
{
    public function __construct(
        public int $files,
        public int $directories,
        public int $totalBytes,
    ) {
    }
}
