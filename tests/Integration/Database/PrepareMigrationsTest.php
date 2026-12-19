<?php

declare(strict_types=1);

namespace Keystead\Tests\Integration\Database;

use Doctrine\DBAL\Connection;
use Doctrine\Migrations\Configuration\Connection\ExistingConnection;
use Doctrine\Migrations\Configuration\Migration\ConfigurationArray;
use Doctrine\Migrations\DependencyFactory;
use Doctrine\Migrations\Tools\Console\Command\MigrateCommand;
use Keystead\Shared\Database\AdvisoryLock;
use Keystead\Tests\Support\ScratchDatabase;
use Keystead\Update\Command\ReleasePrepareCommand;
use Keystead\Update\Database\MigrationStatus;
use Keystead\Update\UpdaterFactory;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Console\Application;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;
use Symfony\Component\Filesystem\Filesystem;
use Symfony\Component\HttpClient\MockHttpClient;

/**
 * keystead:release:prepare against a real database with fixture migrations:
 * migrating, the Docker backup/restore path and the downgrade guard.
 */
#[CoversClass(ReleasePrepareCommand::class)]
#[CoversClass(MigrationStatus::class)]
#[Group('database')]
#[Group('database-tools')]
final class PrepareMigrationsTest extends TestCase
{
    private Connection $connection;
    private string $backupDir;

    protected function setUp(): void
    {
        $this->connection = ScratchDatabase::connect();
        ScratchDatabase::reset($this->connection);
        $this->backupDir = sys_get_temp_dir().'/keystead-prepare-'.bin2hex(random_bytes(4));
    }

    protected function tearDown(): void
    {
        ScratchDatabase::reset($this->connection);
        $this->connection->close();
        new Filesystem()->remove($this->backupDir);
    }

    public function testRunsPendingMigrationsOnce(): void
    {
        $tester = $this->prepare('Good');

        self::assertSame(Command::SUCCESS, $tester->execute(['--no-warmup' => true]), $tester->getDisplay());
        self::assertStringContainsString('Running 1 database migration(s)', $tester->getDisplay());
        self::assertTrue($this->tableExists('ks_fixture_good'));

        $again = $this->prepare('Good');
        self::assertSame(Command::SUCCESS, $again->execute(['--no-warmup' => true]));
        self::assertStringContainsString('Database schema is up to date', $again->getDisplay());
    }

    public function testFailedMigrationIsRolledBackFromTheBackup(): void
    {
        $this->connection->executeStatement('CREATE TABLE ks_existing (id INT NOT NULL, PRIMARY KEY(id))');
        $this->connection->insert('ks_existing', ['id' => 7]);
        $tester = $this->prepare('Failing');

        self::assertSame(Command::FAILURE, $tester->execute(['--no-warmup' => true, '--backup-dir' => $this->backupDir]));

        $display = $tester->getDisplay();
        self::assertStringContainsString('Database backed up to', $display);
        self::assertStringContainsString('Migration failed', $display);
        self::assertStringContainsString('Database restored', $display);
        self::assertFalse($this->tableExists('ks_fixture_partial'));
        self::assertEquals(7, $this->connection->fetchOne('SELECT id FROM ks_existing'));
    }

    public function testFailedMigrationWithoutBackupDirectoryOnlyReportsTheFailure(): void
    {
        $tester = $this->prepare('Failing');

        self::assertSame(Command::FAILURE, $tester->execute(['--no-warmup' => true]));
        self::assertStringNotContainsString('restored', $tester->getDisplay());
    }

    public function testRefusesADatabaseOfANewerRelease(): void
    {
        self::assertSame(Command::SUCCESS, $this->prepare('Good')->execute(['--no-warmup' => true]));
        $this->connection->insert('doctrine_migration_versions', ['version' => 'Keystead\Migrations\Version29990101000000', 'executed_at' => null, 'execution_time' => null]);

        $tester = $this->prepare('Good');
        self::assertSame(Command::FAILURE, $tester->execute(['--no-warmup' => true]));
        self::assertStringContainsString('newer Keystead version', $tester->getDisplay());
    }

    public function testGivesUpWhileAnotherProcessHoldsTheMigrationLock(): void
    {
        $other = ScratchDatabase::connect();
        $lock = new AdvisoryLock($other, ReleasePrepareCommand::LOCK_NAME);
        self::assertTrue($lock->acquire(1));

        try {
            $tester = $this->prepare('Good');
            self::assertSame(Command::FAILURE, $tester->execute(['--no-warmup' => true]));
            self::assertStringContainsString('Another process is migrating', $tester->getDisplay());
            self::assertFalse($this->tableExists('ks_fixture_good'));
        } finally {
            $lock->release();
            $other->close();
        }
    }

    private function prepare(string $fixtureSet): CommandTester
    {
        $dependencyFactory = DependencyFactory::fromConnection(
            new ConfigurationArray([
                'migrations_paths' => ['Keystead\Tests\Fixtures\Migrations\\'.$fixtureSet => \dirname(__DIR__, 2).'/Fixtures/Migrations/'.$fixtureSet],
                'all_or_nothing' => true,
                'transactional' => true,
            ]),
            new ExistingConnection($this->connection),
        );
        $updater = new UpdaterFactory('/nonexistent', '', 'k3rmit-ai/keystead', '', '', new MockHttpClient(), $this->connection, 'configured');

        $application = new Application();
        $application->setAutoExit(false);
        $application->addCommand(new MigrateCommand($dependencyFactory, 'doctrine:migrations:migrate'));
        $application->addCommand(new ReleasePrepareCommand($this->connection, new MigrationStatus($dependencyFactory), $updater, 'configured', 0));

        return new CommandTester($application->find('keystead:release:prepare'));
    }

    private function tableExists(string $name): bool
    {
        foreach ($this->connection->createSchemaManager()->introspectTableNames() as $table) {
            if (strtolower($table->getUnqualifiedName()->getValue()) === $name) {
                return true;
            }
        }

        return false;
    }
}
