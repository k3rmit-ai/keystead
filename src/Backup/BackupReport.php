<?php

declare(strict_types=1);

namespace Keystead\Backup;

/**
 * The result of checking a backup file without writing anything.
 */
final readonly class BackupReport
{
    /**
     * @param array<string, int> $counts   rows per table
     * @param list<string>       $problems why the backup cannot be trusted; empty when it is intact
     * @param list<string>       $notes    why it cannot be restored into this installation as it is
     */
    public function __construct(
        public string $path,
        public ?BackupHeader $header,
        public string $prefix,
        public array $counts,
        public int $auditEvents,
        public array $problems,
        public array $notes,
    ) {
    }

    public function intact(): bool
    {
        return [] === $this->problems;
    }

    public function restorable(): bool
    {
        return $this->intact() && [] === $this->notes;
    }
}
