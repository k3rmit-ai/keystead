<?php

declare(strict_types=1);

namespace Keystead\Update\Backup;

interface DatabaseBackup
{
    /**
     * Creates an encrypted backup before migrations run.
     *
     * @return string|null handle for restore(), or null if there is nothing to back up
     */
    public function create(string $targetDirectory): ?string;

    public function restore(string $handle): void;
}
