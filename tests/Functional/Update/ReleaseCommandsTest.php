<?php

declare(strict_types=1);

namespace Keystead\Tests\Functional\Update;

use Keystead\Update\Command\ReleaseHealthCommand;
use Keystead\Update\Command\ReleasePrepareCommand;
use PHPUnit\Framework\Attributes\CoversClass;
use Symfony\Bundle\FrameworkBundle\Console\Application;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;

#[CoversClass(ReleaseHealthCommand::class)]
#[CoversClass(ReleasePrepareCommand::class)]
final class ReleaseCommandsTest extends KernelTestCase
{
    public function testHealthReportsOk(): void
    {
        $share = \dirname(__DIR__, 3).'/var/share';
        if (!is_dir($share)) {
            mkdir($share, 0o755, true);
        }
        $tester = new CommandTester(new Application(self::bootKernel())->find('keystead:release:health'));

        self::assertSame(Command::SUCCESS, $tester->execute([]));
        self::assertStringContainsString('ok', $tester->getDisplay());
    }

    public function testHealthFailsWhenShareDirectoryIsMissing(): void
    {
        $tester = new CommandTester(new ReleaseHealthCommand('/nonexistent/keystead-share'));

        self::assertSame(Command::FAILURE, $tester->execute([]));
        self::assertStringContainsString('Share directory is missing', $tester->getDisplay());
    }

    public function testPrepareWarmsTheCache(): void
    {
        $application = new Application(self::bootKernel());
        $application->setAutoExit(false);
        $tester = new CommandTester($application->find('keystead:release:prepare'));

        self::assertSame(Command::SUCCESS, $tester->execute([]));
    }

    public function testPrepareCanSkipTheCacheWarmup(): void
    {
        $application = new Application(self::bootKernel());
        $tester = new CommandTester($application->find('keystead:release:prepare'));

        self::assertSame(Command::SUCCESS, $tester->execute(['--no-warmup' => true]));
        self::assertStringContainsString('Cache warm-up skipped', $tester->getDisplay());
    }

    public function testPrepareNeedsAnApplication(): void
    {
        self::assertSame(Command::FAILURE, new CommandTester(new ReleasePrepareCommand())->execute([]));
    }
}
