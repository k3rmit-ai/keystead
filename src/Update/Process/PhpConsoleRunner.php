<?php

declare(strict_types=1);

namespace Keystead\Update\Process;

use Keystead\Update\UpdateFailed;
use Symfony\Component\Process\Exception\ProcessTimedOutException;
use Symfony\Component\Process\Process;

/**
 * Runs console commands of the *new* release in a separate PHP process, so
 * the new code prepares itself (cache, migrations) with its own
 * configuration. Environment variables loaded by the old release's Dotenv
 * are not passed on.
 */
final readonly class PhpConsoleRunner implements ReleaseCommandRunner
{
    private const int OUTPUT_TAIL = 2000;

    public function __construct(private string $phpBinary = \PHP_BINARY)
    {
    }

    public function run(string $releaseDir, array $arguments, int $timeoutSeconds): void
    {
        $console = $releaseDir.'/bin/console';
        if (!is_file($console)) {
            throw UpdateFailed::at('command', 'The release has no bin/console.');
        }

        $process = new Process([$this->phpBinary, $console, ...$arguments, '--no-interaction'], $releaseDir, $this->cleanEnvironment(), null, $timeoutSeconds);

        try {
            $process->run();
        } catch (ProcessTimedOutException $e) {
            throw UpdateFailed::at('command', \sprintf('"%s" timed out after %d s.', implode(' ', $arguments), $timeoutSeconds), $e);
        }

        if (!$process->isSuccessful()) {
            $output = trim($process->getErrorOutput()."\n".$process->getOutput());
            throw UpdateFailed::at('command', \sprintf('"%s" failed with exit code %d: %s', implode(' ', $arguments), (int) $process->getExitCode(), substr($output, -self::OUTPUT_TAIL)));
        }
    }

    /**
     * @return array<string, false>
     */
    private function cleanEnvironment(): array
    {
        $names = ['APP_ENV', 'APP_DEBUG', 'APP_SECRET', 'APP_SHARE_DIR', 'SYMFONY_DOTENV_VARS', 'SYMFONY_DOTENV_PATH'];
        $loaded = $_SERVER['SYMFONY_DOTENV_VARS'] ?? $_ENV['SYMFONY_DOTENV_VARS'] ?? '';
        if (\is_string($loaded) && '' !== $loaded) {
            $names = [...$names, ...explode(',', $loaded)];
        }

        return array_fill_keys($names, false);
    }
}
