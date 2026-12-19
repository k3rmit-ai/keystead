<?php

declare(strict_types=1);

namespace Keystead\Tests\Integration\Database;

use Doctrine\DBAL\Connection;
use Keystead\Shared\Database\DatabaseParameters;
use Keystead\Tests\Support\ScratchDatabase;
use Keystead\Update\Backup\BackupFailed;
use Keystead\Update\Backup\DumpDatabaseBackup;
use Keystead\Update\Backup\ProcessToolRunner;
use Keystead\Update\Backup\ToolRunner;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Filesystem\Filesystem;

/**
 * Runs the real dump and restore tools against the scratch database.
 */
#[CoversClass(DumpDatabaseBackup::class)]
#[CoversClass(ProcessToolRunner::class)]
#[CoversClass(DatabaseParameters::class)]
#[Group('database')]
#[Group('database-tools')]
final class DumpDatabaseBackupTest extends TestCase
{
    private Connection $connection;
    private string $directory;

    protected function setUp(): void
    {
        $this->connection = ScratchDatabase::connect();
        ScratchDatabase::reset($this->connection);
        $this->directory = sys_get_temp_dir().'/keystead-backup-'.bin2hex(random_bytes(4));
    }

    protected function tearDown(): void
    {
        ScratchDatabase::reset($this->connection);
        $this->connection->close();
        new Filesystem()->remove($this->directory);
    }

    public function testRestoreReturnsTheDatabaseToTheBackedUpState(): void
    {
        $this->connection->executeStatement('CREATE TABLE ks_account (id INT NOT NULL, name VARCHAR(100) NOT NULL, PRIMARY KEY(id))');
        $this->connection->executeStatement('CREATE TABLE ks_child (id INT NOT NULL, account_id INT NOT NULL, PRIMARY KEY(id), FOREIGN KEY (account_id) REFERENCES ks_account (id))');
        $this->connection->insert('ks_account', ['id' => 1, 'name' => 'Zoë 🔑 "quoted" \\ back']);
        $this->connection->insert('ks_account', ['id' => 2, 'name' => 'second']);
        $this->connection->insert('ks_child', ['id' => 10, 'account_id' => 1]);

        $backup = $this->backup();
        $handle = $backup->create($this->directory);

        // What a failed migration might leave behind.
        $this->connection->insert('ks_account', ['id' => 3, 'name' => 'added later']);
        $this->connection->executeStatement('DROP TABLE ks_child');
        $this->connection->executeStatement('CREATE TABLE ks_new_table (id INT NOT NULL, PRIMARY KEY(id))');

        $backup->restore($handle);

        $tables = array_map(static fn ($name): string => strtolower($name->getUnqualifiedName()->getValue()), $this->connection->createSchemaManager()->introspectTableNames());
        sort($tables);
        self::assertSame(['ks_account', 'ks_child'], array_values(array_filter($tables, static fn (string $t): bool => str_starts_with($t, 'ks_'))));
        self::assertSame(
            [['id' => 1, 'name' => 'Zoë 🔑 "quoted" \\ back'], ['id' => 2, 'name' => 'second']],
            array_map(static fn (array $row): array => ['id' => self::int($row['id'] ?? null), 'name' => $row['name'] ?? null], $this->connection->fetchAllAssociative('SELECT id, name FROM ks_account ORDER BY id')),
        );
        self::assertSame(1, self::int($this->connection->fetchOne('SELECT COUNT(*) FROM ks_child')));
    }

    public function testBackupIsPrivateAndLeavesNoCredentialsBehind(): void
    {
        $this->connection->executeStatement('CREATE TABLE ks_account (id INT NOT NULL, PRIMARY KEY(id))');

        $handle = $this->backup()->create($this->directory);

        self::assertMatchesRegularExpression('/^keystead-db-\d{14}-[0-9a-f]{8}\.(sql|pgdump)$/', basename($handle));
        self::assertSame(0o600, fileperms($handle) & 0o777);
        self::assertSame(0o700, fileperms($this->directory) & 0o777);
        self::assertSame([basename($handle)], $this->files());
    }

    public function testKeepsOnlyTheNewestBackups(): void
    {
        mkdir($this->directory, 0o700, true);
        foreach (['20200101000000-aaaaaaaa', '20210101000000-bbbbbbbb'] as $stamp) {
            touch($this->directory.'/keystead-db-'.$stamp.'.sql');
        }
        touch($this->directory.'/unrelated.txt');

        $handle = $this->backup(keep: 2)->create($this->directory);

        $files = $this->files();
        self::assertContains(basename($handle), $files);
        self::assertContains('keystead-db-20210101000000-bbbbbbbb.sql', $files);
        self::assertNotContains('keystead-db-20200101000000-aaaaaaaa.sql', $files);
        self::assertContains('unrelated.txt', $files);
    }

    public function testPreflightPassesWithTheInstalledTools(): void
    {
        self::assertSame([], $this->backup()->preflight());
    }

    public function testPreflightReportsMissingTools(): void
    {
        $problems = new DumpDatabaseBackup($this->connection, new NoTools())->preflight();

        self::assertGreaterThanOrEqual(2, \count($problems));
        self::assertStringContainsString('is not installed', $problems[0]);
    }

    public function testFailedDumpLeavesNothingBehind(): void
    {
        try {
            new DumpDatabaseBackup($this->connection, new FailingTools())->create($this->directory);
            self::fail('Expected BackupFailed');
        } catch (BackupFailed $e) {
            self::assertStringContainsString('simulated failure', $e->getMessage());
        }

        self::assertSame([], $this->files());
    }

    public function testEmptyBackupIsRejectedBeforeAnythingIsDropped(): void
    {
        $this->connection->executeStatement('CREATE TABLE ks_account (id INT NOT NULL, PRIMARY KEY(id))');
        mkdir($this->directory, 0o700, true);
        $empty = $this->directory.'/keystead-db-20260101000000-abcdef01.sql';
        touch($empty);

        try {
            $this->backup()->restore($empty);
            self::fail('Expected BackupFailed');
        } catch (BackupFailed $e) {
            self::assertStringContainsString('empty', $e->getMessage());
        }
        self::assertSame(0, self::int($this->connection->fetchOne('SELECT COUNT(*) FROM ks_account')));
    }

    public function testRestoreRejectsFilesThatAreNoBackup(): void
    {
        $this->expectException(BackupFailed::class);

        $this->backup()->restore('/etc/passwd');
    }

    private static function int(mixed $value): int
    {
        self::assertIsNumeric($value);

        return (int) $value;
    }

    /**
     * @return list<string>
     */
    private function files(): array
    {
        $entries = is_dir($this->directory) ? scandir($this->directory) : [];

        return array_values(array_diff(false === $entries ? [] : $entries, ['.', '..']));
    }

    private function backup(int $keep = 5): DumpDatabaseBackup
    {
        return new DumpDatabaseBackup($this->connection, new ProcessToolRunner(), $keep, 120);
    }
}

final readonly class NoTools implements ToolRunner
{
    public function find(string $name): ?string
    {
        return null;
    }

    public function run(array $command, array $environment = [], ?string $stdinFile = null, int $timeoutSeconds = 3600): string
    {
        throw new BackupFailed('not installed');
    }
}

final readonly class FailingTools implements ToolRunner
{
    public function find(string $name): string
    {
        return '/usr/bin/'.$name;
    }

    public function run(array $command, array $environment = [], ?string $stdinFile = null, int $timeoutSeconds = 3600): string
    {
        if (\in_array('--version', $command, true)) {
            return 'mariadb-dump from 11.8.0-MariaDB';
        }
        foreach ($command as $argument) {
            if (str_starts_with($argument, '--result-file=') || str_starts_with($argument, '--file=')) {
                file_put_contents(substr($argument, (int) strpos($argument, '=') + 1), 'partial');
            }
        }

        throw new BackupFailed('simulated failure');
    }
}
