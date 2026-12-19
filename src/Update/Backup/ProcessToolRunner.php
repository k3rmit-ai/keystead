<?php

declare(strict_types=1);

namespace Keystead\Update\Backup;

use Symfony\Component\Process\Exception\ProcessTimedOutException;
use Symfony\Component\Process\ExecutableFinder;
use Symfony\Component\Process\Process;

final readonly class ProcessToolRunner implements ToolRunner
{
    private const int ERROR_TAIL = 2000;

    public function find(string $name): ?string
    {
        return new ExecutableFinder()->find($name);
    }

    public function run(array $command, array $environment = [], ?string $stdinFile = null, int $timeoutSeconds = 3600): string
    {
        $input = null;
        if (null !== $stdinFile) {
            $input = fopen($stdinFile, 'r');
            if (false === $input) {
                throw new BackupFailed(\sprintf('Cannot read %s.', basename($stdinFile)));
            }
        }

        $process = new Process($command, null, $environment, $input, $timeoutSeconds);
        try {
            $process->run();
        } catch (ProcessTimedOutException $e) {
            throw new BackupFailed(\sprintf('%s timed out after %d s.', basename($command[0] ?? ''), $timeoutSeconds), 0, $e);
        } finally {
            if (\is_resource($input)) {
                fclose($input);
            }
        }

        if (!$process->isSuccessful()) {
            throw new BackupFailed(\sprintf('%s failed with exit code %d: %s', basename($command[0] ?? ''), (int) $process->getExitCode(), substr(trim($process->getErrorOutput()), -self::ERROR_TAIL)));
        }

        return $process->getOutput();
    }
}
