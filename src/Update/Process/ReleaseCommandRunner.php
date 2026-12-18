<?php

declare(strict_types=1);

namespace Keystead\Update\Process;

interface ReleaseCommandRunner
{
    /**
     * Runs `bin/console` of the given release. Throws UpdateFailed on failure.
     *
     * @param list<string> $arguments
     */
    public function run(string $releaseDir, array $arguments, int $timeoutSeconds): void;
}
