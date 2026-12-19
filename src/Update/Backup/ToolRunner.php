<?php

declare(strict_types=1);

namespace Keystead\Update\Backup;

/**
 * Runs an external database tool (mariadb-dump, pg_dump, ...).
 */
interface ToolRunner
{
    /**
     * Finds an executable by name; null if it is not installed.
     */
    public function find(string $name): ?string;

    /**
     * Runs the command and returns its standard output.
     *
     * @param list<string>          $command
     * @param array<string, string> $environment added to the inherited environment
     * @param string|null           $stdinFile   file passed on standard input
     *
     * @throws BackupFailed if the command fails or times out
     */
    public function run(array $command, array $environment = [], ?string $stdinFile = null, int $timeoutSeconds = 3600): string;
}
