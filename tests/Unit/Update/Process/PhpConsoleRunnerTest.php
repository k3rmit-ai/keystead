<?php

declare(strict_types=1);

namespace Keystead\Tests\Unit\Update\Process;

use Keystead\Update\Process\PhpConsoleRunner;
use Keystead\Update\UpdateFailed;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Filesystem\Filesystem;

#[CoversClass(PhpConsoleRunner::class)]
final class PhpConsoleRunnerTest extends TestCase
{
    private string $release;

    protected function setUp(): void
    {
        $this->release = sys_get_temp_dir().'/keystead-run-'.bin2hex(random_bytes(6));
        mkdir($this->release.'/bin', 0o755, true);
        file_put_contents($this->release.'/bin/console', <<<'PHP'
            <?php
            $args = array_slice($argv, 1);
            file_put_contents(__DIR__.'/../args.json', json_encode(['args' => $args, 'app_env' => getenv('APP_ENV'), 'cwd' => getcwd()]));
            if (in_array('fail', $args, true)) { fwrite(STDERR, "boom\n"); exit(3); }
            echo "done\n";
            PHP);
    }

    protected function tearDown(): void
    {
        new Filesystem()->remove($this->release);
    }

    public function testRunsTheReleaseConsoleWithoutInheritingDotenvVariables(): void
    {
        $_ENV['APP_ENV'] = 'test';
        putenv('APP_ENV=test');

        try {
            new PhpConsoleRunner()->run($this->release, ['keystead:release:prepare'], 30);
        } finally {
            putenv('APP_ENV');
        }

        $data = json_decode((string) file_get_contents($this->release.'/args.json'), true);
        self::assertIsArray($data);
        self::assertSame(['keystead:release:prepare', '--no-interaction'], $data['args'] ?? null);
        self::assertFalse($data['app_env'] ?? null);
        $cwd = $data['cwd'] ?? null;
        self::assertIsString($cwd);
        self::assertSame(realpath($this->release), realpath($cwd));
    }

    public function testFailureIncludesExitCodeAndOutput(): void
    {
        try {
            new PhpConsoleRunner()->run($this->release, ['fail'], 30);
            self::fail('Expected UpdateFailed');
        } catch (UpdateFailed $e) {
            self::assertStringContainsString('exit code 3', $e->getMessage());
            self::assertStringContainsString('boom', $e->getMessage());
        }
    }

    public function testRejectsReleaseWithoutConsole(): void
    {
        unlink($this->release.'/bin/console');

        $this->expectException(UpdateFailed::class);
        new PhpConsoleRunner()->run($this->release, ['x'], 30);
    }
}
