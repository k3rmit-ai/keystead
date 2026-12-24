<?php

declare(strict_types=1);

namespace Keystead\Backup;

final readonly class BackupResult
{
    /**
     * @param array<string, int> $counts rows per table
     */
    public function __construct(
        public string $path,
        public BackupHeader $header,
        public string $prefix,
        public array $counts,
        public int $bytes,
    ) {
    }
}
