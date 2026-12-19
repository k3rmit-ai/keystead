<?php

declare(strict_types=1);

namespace Keystead\Update\Backup;

interface DatabaseBackup
{
    /**
     * Checked during the update preflight, before maintenance mode.
     *
     * @return list<string> problems that would make create() fail
     */
    public function preflight(): array;

    /**
     * Backs up the database before migrations run.
     *
     * @return string|null handle for restore(), or null if there is nothing to back up
     */
    public function create(string $targetDirectory): ?string;

    public function restore(string $handle): void;
}
