<?php

declare(strict_types=1);

namespace Keystead\Tests\Functional\Update;

use Doctrine\DBAL\Connection;
use Doctrine\DBAL\DriverManager;
use Keystead\Update\Command\ReleaseHealthCommand;
use Keystead\Update\Command\ReleasePrepareCommand;
use Keystead\Update\Database\MigrationStatus;
use Keystead\Update\UpdaterFactory;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Bundle\FrameworkBundle\Console\Application;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;

#[CoversClass(ReleaseHealthCommand::class)]
#[CoversClass(ReleasePrepareCommand::class)]
#[CoversClass(MigrationStatus::class)]
#[Group('database')]
final class ReleaseCommandsTest extends KernelTestCase
{
    public function testHealthReportsOk(): void
    {
        $share = \dirname(__DIR__, 3).'/var/share';
        if (!is_dir($share)) {
            mkdir($share, 0o755, true);
        }
        $tester = new CommandTester(new Application(self::bootKernel())->find('keystead:release:health'));

        self::assertSame(Command::SUCCESS, $tester->execute([]), $tester->getDisplay());
        self::assertStringContainsString('ok', $tester->getDisplay());
    }

    public function testHealthFailsWhenShareDirectoryIsMissing(): void
    {
        $tester = new CommandTester(new ReleaseHealthCommand($this->connection(), $this->migrationStatus(), '/nonexistent/keystead-share'));

        self::assertSame(Command::FAILURE, $tester->execute([]));
        self::assertStringContainsString('Share directory is missing', $tester->getDisplay());
    }

    public function testHealthFailsWhenTheDatabaseIsUnreachable(): void
    {
        $tester = new CommandTester(new ReleaseHealthCommand(self::unreachable(), $this->migrationStatus(), sys_get_temp_dir()));

        self::assertSame(Command::FAILURE, $tester->execute([]));
        self::assertStringContainsString('Database is not reachable', $tester->getDisplay());
    }

    public function testPrepareWarmsTheCacheAndChecksTheSchema(): void
    {
        $application = new Application(self::bootKernel());
        $application->setAutoExit(false);
        $tester = new CommandTester($application->find('keystead:release:prepare'));

        self::assertSame(Command::SUCCESS, $tester->execute([]), $tester->getDisplay());
        self::assertStringContainsString('Database schema is up to date', $tester->getDisplay());
    }

    public function testPrepareCanSkipTheCacheWarmup(): void
    {
        $application = new Application(self::bootKernel());
        $tester = new CommandTester($application->find('keystead:release:prepare'));

        self::assertSame(Command::SUCCESS, $tester->execute(['--no-warmup' => true]));
        self::assertStringContainsString('Cache warm-up skipped', $tester->getDisplay());
    }

    public function testPrepareRequiresADatabaseUrl(): void
    {
        $tester = new CommandTester($this->prepare($this->connection(), ''));

        self::assertSame(Command::FAILURE, $tester->execute(['--no-warmup' => true]));
        self::assertStringContainsString('DATABASE_URL is not set', $tester->getDisplay());
    }

    public function testPrepareFailsWhenTheDatabaseIsUnreachable(): void
    {
        $tester = new CommandTester($this->prepare(self::unreachable(), 'configured'));

        self::assertSame(Command::FAILURE, $tester->execute(['--no-warmup' => true]));
        self::assertStringContainsString('Cannot connect to the database', $tester->getDisplay());
    }

    public function testPrepareNeedsAnApplicationToWarmTheCache(): void
    {
        $this->expectException(\LogicException::class);

        new CommandTester($this->prepare($this->connection(), 'configured'))->execute([]);
    }

    private function prepare(Connection $connection, string $databaseUrl): ReleasePrepareCommand
    {
        return new ReleasePrepareCommand($connection, $this->migrationStatus(), self::getContainer()->get(UpdaterFactory::class), $databaseUrl, 0);
    }

    private function connection(): Connection
    {
        return self::getContainer()->get(Connection::class);
    }

    private function migrationStatus(): MigrationStatus
    {
        return self::getContainer()->get(MigrationStatus::class);
    }

    private static function unreachable(): Connection
    {
        return DriverManager::getConnection(['driver' => 'pdo_mysql', 'host' => '127.0.0.1', 'port' => 1, 'user' => 'nobody', 'dbname' => 'none', 'serverVersion' => '8.4.0']);
    }
}
