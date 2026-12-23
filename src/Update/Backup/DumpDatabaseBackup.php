<?php

declare(strict_types=1);

namespace Keystead\Update\Backup;

use Doctrine\DBAL\Connection;
use Keystead\Shared\Database\DatabaseFamily;
use Keystead\Shared\Database\DatabaseParameters;
use Keystead\Shared\Database\DatabaseTls;

/**
 * Pre-migration backup with the database's own dump tools (ADR 0006).
 *
 * MySQL/MariaDB: mariadb-dump (or mysqldump) and the mariadb/mysql client.
 * PostgreSQL: pg_dump in custom format, pg_restore and psql.
 *
 * Credentials reach the tools through a 0600 file that exists only while
 * the tool runs, never through the command line. Backups are written
 * 0600 into a directory only the deploy user can read. They are snapshots
 * for rolling back a failed update, not a replacement for regular backups.
 * Secrets inside are envelope-encrypted by the application; the root key
 * is never part of a dump.
 *
 * restore() first drops every table, view and sequence in the database
 * (PostgreSQL: in the current schema), so tables a failed migration
 * created do not survive the rollback. The backup is checked (non-empty,
 * readable table of contents) before anything is dropped. Keystead's
 * migrations create only tables, indexes and sequences; other PostgreSQL
 * objects (types, functions) are not dropped and would make the restore
 * fail, which leaves maintenance mode on for manual intervention.
 */
final readonly class DumpDatabaseBackup implements DatabaseBackup
{
    private const string NAME_PATTERN = '/^keystead-db-\d{14}-[0-9a-f]{8}\.(sql|pgdump)$/D';
    private const string IDENTIFIER_PATTERN = '/^[A-Za-z0-9_$][A-Za-z0-9_$-]{0,63}$/D';

    public function __construct(
        private Connection $connection,
        private ToolRunner $tools,
        private int $keep = 5,
        private int $timeoutSeconds = 3600,
        private ?DatabaseTls $tls = null,
    ) {
    }

    public function preflight(): array
    {
        try {
            $parameters = $this->parameters();
        } catch (\Throwable $e) {
            return ['The database is not reachable: '.$e->getMessage()];
        }

        $problems = [];
        foreach ($this->requiredTools($parameters->family) as $candidates) {
            if (null === $this->findAny($candidates)) {
                $problems[] = \sprintf('Database tool %s is not installed (needed for the pre-update backup).', implode(' or ', $candidates));
            }
        }

        if (DatabaseFamily::PostgreSql === $parameters->family && [] === $problems) {
            $client = $this->pgDumpMajor();
            $versionNumber = $this->connection->fetchOne('SHOW server_version_num');
            $server = intdiv(is_numeric($versionNumber) ? (int) $versionNumber : 0, 10000);
            if (null === $client || $client < $server) {
                $problems[] = \sprintf('pg_dump %s cannot back up PostgreSQL %d; install postgresql-client-%d or newer.', null === $client ? '(unknown version)' : (string) $client, $server, $server);
            }
        }

        return $problems;
    }

    public function create(string $targetDirectory): string
    {
        $parameters = $this->parameters();
        $this->ensureDirectory($targetDirectory);

        $extension = DatabaseFamily::PostgreSql === $parameters->family ? 'pgdump' : 'sql';
        $file = \sprintf('%s/keystead-db-%s-%s.%s', $targetDirectory, gmdate('YmdHis'), bin2hex(random_bytes(4)), $extension);

        try {
            $this->withCredentials($parameters, $targetDirectory, function (string $credentials) use ($parameters, $file): void {
                if (DatabaseFamily::PostgreSql === $parameters->family) {
                    $this->tools->run([
                        $this->tool(['pg_dump']), '--format=custom', '--no-owner', '--no-privileges', '--no-password',
                        '--schema='.$this->currentSchema(), '--file='.$file,
                        ...$this->pgConnectionArguments($parameters),
                    ], $this->pgEnvironment($parameters, $credentials), null, $this->timeoutSeconds);

                    return;
                }

                $dump = $this->tool(['mariadb-dump', 'mysqldump']);
                $this->tools->run([
                    $dump, '--defaults-extra-file='.$credentials,
                    '--single-transaction', '--quick', '--routines', '--triggers', '--hex-blob', '--no-tablespaces',
                    '--skip-comments', '--default-character-set=utf8mb4',
                    ...$this->mysqlToolOptions($dump, true),
                    '--result-file='.$file, $parameters->database,
                ], [], null, $this->timeoutSeconds);
            });
        } catch (\Throwable $e) {
            if (is_file($file)) {
                unlink($file);
            }

            throw $e instanceof BackupFailed ? $e : new BackupFailed($e->getMessage(), 0, $e);
        }

        if (!is_file($file) || 0 === filesize($file)) {
            throw new BackupFailed('The database dump is empty.');
        }
        chmod($file, 0o600);
        $this->prune($targetDirectory, $file);

        return $file;
    }

    public function restore(string $handle): void
    {
        if (1 !== preg_match(self::NAME_PATTERN, basename($handle)) || !is_file($handle) || is_link($handle)) {
            throw new BackupFailed('Not a Keystead database backup: '.basename($handle));
        }

        $parameters = $this->parameters();

        // Check that the backup is usable before anything is dropped.
        $tools = DatabaseFamily::PostgreSql === $parameters->family ? [$this->tool(['pg_restore']), $this->tool(['psql'])] : [$this->tool(['mariadb', 'mysql'])];
        if (0 === (int) filesize($handle)) {
            throw new BackupFailed('The database backup is empty: '.basename($handle));
        }
        $list = null;
        if (DatabaseFamily::PostgreSql === $parameters->family) {
            $list = \dirname($handle).'/.restore-list-'.bin2hex(random_bytes(8));
            file_put_contents($list, self::withoutSchemaEntries($this->tools->run([$tools[0], '--list', $handle], [], null, 300)));
        }

        try {
            $this->dropAll($parameters->family);
            $this->withCredentials($parameters, \dirname($handle), function (string $credentials) use ($parameters, $handle, $tools, $list): void {
                if (null !== $list) {
                    $this->restorePostgreSql($parameters, $credentials, $handle, $list, $tools[0], $tools[1]);

                    return;
                }

                $this->tools->run([
                    $tools[0], '--defaults-extra-file='.$credentials,
                    '--default-character-set=utf8mb4', ...$this->mysqlToolOptions($tools[0], false), $parameters->database,
                ], [], $handle, $this->timeoutSeconds);
            });
        } finally {
            if (null !== $list && is_file($list)) {
                unlink($list);
            }
        }
    }

    /**
     * pg_restore writes an SQL script, which psql applies in one
     * transaction. Going through a script lets us drop
     * "SET transaction_timeout", which pg_restore 17+ emits unconditionally
     * and PostgreSQL 16 rejects.
     */
    private function restorePostgreSql(DatabaseParameters $parameters, string $credentials, string $handle, string $list, string $pgRestore, string $psql): void
    {
        $script = \dirname($handle).'/.restore-'.bin2hex(random_bytes(8)).'.sql';
        $filtered = $script.'.filtered';
        try {
            $this->tools->run([$pgRestore, '--no-owner', '--no-privileges', '--use-list='.$list, '--file='.$script, $handle], [], null, $this->timeoutSeconds);
            self::filterScript($script, $filtered);
            $this->tools->run([
                $psql, '--no-password', '--quiet', '--no-psqlrc', '--single-transaction', '--set=ON_ERROR_STOP=1',
                '--file='.$filtered, ...$this->pgConnectionArguments($parameters),
            ], $this->pgEnvironment($parameters, $credentials), null, $this->timeoutSeconds);
        } finally {
            foreach ([$script, $filtered] as $file) {
                if (is_file($file)) {
                    unlink($file);
                }
            }
        }
    }

    private static function filterScript(string $source, string $target): void
    {
        $in = fopen($source, 'r');
        $out = fopen($target, 'x');
        if (false === $in || false === $out) {
            throw new BackupFailed('Cannot prepare the restore script.');
        }
        chmod($target, 0o600);
        try {
            while (false !== ($line = fgets($in))) {
                if (!str_starts_with($line, 'SET transaction_timeout')) {
                    fwrite($out, $line);
                }
            }
        } finally {
            fclose($in);
            fclose($out);
        }
    }

    /**
     * Option file for the MySQL tools (section [client]) or a .pgpass file.
     */
    public static function credentialsFile(DatabaseParameters $parameters): string
    {
        if (DatabaseFamily::PostgreSql === $parameters->family) {
            return '*:*:*:*:'.addcslashes($parameters->password, '\\:')."\n";
        }

        $lines = ['[client]', 'user='.self::optionValue($parameters->user), 'password='.self::optionValue($parameters->password)];
        if (null !== $parameters->socket) {
            $lines[] = 'socket='.self::optionValue($parameters->socket);
        } else {
            $lines[] = 'host='.self::optionValue($parameters->host ?? 'localhost');
            if (null !== $parameters->port) {
                $lines[] = 'port='.$parameters->port;
            }
        }

        return implode("\n", $lines)."\n";
    }

    /**
     * The schema itself still exists after dropAll() (and is usually owned
     * by someone else), so pg_restore must not try to create or comment it.
     */
    public static function withoutSchemaEntries(string $tableOfContents): string
    {
        $lines = array_filter(
            explode("\n", $tableOfContents),
            static fn (string $line): bool => 1 !== preg_match('/^\d+;\s+\d+\s+\d+\s+(SCHEMA|COMMENT\s+-\s+SCHEMA)\s/', $line),
        );

        return implode("\n", $lines);
    }

    private static function optionValue(string $value): string
    {
        return '"'.addcslashes($value, '\\"').'"';
    }

    private function parameters(): DatabaseParameters
    {
        $parameters = DatabaseParameters::fromConnection($this->connection);
        if (1 !== preg_match(self::IDENTIFIER_PATTERN, $parameters->database)) {
            throw new BackupFailed('The database name contains characters the backup does not support.');
        }

        return $parameters;
    }

    /**
     * @param \Closure(string): void $action receives the credentials file path
     */
    private function withCredentials(DatabaseParameters $parameters, string $directory, \Closure $action): void
    {
        $path = $directory.'/.credentials-'.bin2hex(random_bytes(8));
        if (false === touch($path) || !chmod($path, 0o600)) {
            throw new BackupFailed('Cannot create the credentials file for the database tools.');
        }

        try {
            if (false === file_put_contents($path, self::credentialsFile($parameters))) {
                throw new BackupFailed('Cannot write the credentials file for the database tools.');
            }
            $action($path);
        } finally {
            if (is_file($path)) {
                unlink($path);
            }
        }
    }

    /**
     * @return list<string>
     */
    private function pgConnectionArguments(DatabaseParameters $parameters): array
    {
        $arguments = ['--username='.$parameters->user, '--dbname='.$parameters->database];
        $host = $parameters->socket ?? $parameters->host;
        if (null !== $host) {
            $arguments[] = '--host='.$host;
        }
        if (null !== $parameters->port) {
            $arguments[] = '--port='.$parameters->port;
        }

        return $arguments;
    }

    /**
     * @return array<string, string>
     */
    private function pgEnvironment(DatabaseParameters $parameters, string $credentials): array
    {
        $environment = ['PGPASSFILE' => $credentials];
        if (null !== $parameters->sslMode) {
            $environment['PGSSLMODE'] = $parameters->sslMode;
        }

        return $environment;
    }

    /**
     * Options that depend on whose tool is installed.
     *
     * With KEYSTEAD_DATABASE_TLS_CA (DatabaseTls) the tools require TLS and
     * verify the certificate and host name like the application does.
     * Without it: MariaDB clients since 11.4 verify the server certificate
     * by default and refuse the self-signed certificates MySQL generates.
     * The application's connection does not verify certificates then
     * either, so the tools behave the same: TLS when the server offers it,
     * no verification.
     *
     * Oracle's mysqldump needs the other two options to produce a dump that
     * restores without SUPER privileges and that works against MariaDB.
     *
     * @return list<string>
     */
    private function mysqlToolOptions(string $binary, bool $isDump): array
    {
        $mariadb = str_contains($this->tools->run([$binary, '--version'], [], null, 30), 'MariaDB');
        $tls = null !== $this->tls && $this->tls->enabled() ? $this->tls->mysqlToolOptions($mariadb) : null;
        if ($mariadb) {
            return $tls ?? ['--skip-ssl-verify-server-cert'];
        }

        return [...($tls ?? []), ...($isDump ? ['--set-gtid-purged=OFF', '--column-statistics=0'] : [])];
    }

    private function currentSchema(): string
    {
        $schema = $this->connection->fetchOne('SELECT current_schema()');
        if (!\is_string($schema) || 1 !== preg_match(self::IDENTIFIER_PATTERN, $schema)) {
            throw new BackupFailed('Cannot determine the PostgreSQL schema.');
        }

        return $schema;
    }

    private function dropAll(DatabaseFamily $family): void
    {
        if (DatabaseFamily::PostgreSql === $family) {
            $schema = $this->currentSchema();
            $this->connection->transactional(static function (Connection $connection) use ($schema): void {
                $objects = [
                    'VIEW' => 'SELECT viewname FROM pg_views WHERE schemaname = ?',
                    'TABLE' => 'SELECT tablename FROM pg_tables WHERE schemaname = ?',
                    'SEQUENCE' => 'SELECT sequence_name FROM information_schema.sequences WHERE sequence_schema = ?',
                ];
                foreach ($objects as $type => $query) {
                    foreach ($connection->fetchFirstColumn($query, [$schema]) as $name) {
                        $connection->executeStatement(\sprintf('DROP %s IF EXISTS %s.%s CASCADE', $type, $connection->quoteSingleIdentifier($schema), $connection->quoteSingleIdentifier(self::name($name))));
                    }
                }
            });

            return;
        }

        $rows = $this->connection->fetchAllNumeric('SELECT table_name, table_type FROM information_schema.tables WHERE table_schema = DATABASE()');
        $this->connection->executeStatement('SET FOREIGN_KEY_CHECKS = 0');
        try {
            foreach ($rows as $row) {
                $type = 'VIEW' === ($row[1] ?? null) ? 'VIEW' : 'TABLE';
                $this->connection->executeStatement(\sprintf('DROP %s IF EXISTS %s', $type, $this->connection->quoteSingleIdentifier(self::name($row[0] ?? null))));
            }
        } finally {
            $this->connection->executeStatement('SET FOREIGN_KEY_CHECKS = 1');
        }
    }

    private static function name(mixed $value): string
    {
        if (!\is_string($value) || '' === $value) {
            throw new BackupFailed('Unexpected object name in the database catalogue.');
        }

        return $value;
    }

    private function prune(string $directory, string $keepFile): void
    {
        $backups = array_values(array_filter(
            self::entries($directory),
            static fn (string $name): bool => 1 === preg_match(self::NAME_PATTERN, $name),
        ));
        foreach (\array_slice($backups, max(1, $this->keep)) as $name) {
            $path = $directory.'/'.$name;
            if ($path !== $keepFile && is_file($path) && !is_link($path)) {
                unlink($path);
            }
        }
    }

    /**
     * @return list<string>
     */
    private static function entries(string $directory): array
    {
        $entries = scandir($directory, \SCANDIR_SORT_DESCENDING);

        return false === $entries ? [] : $entries;
    }

    private function ensureDirectory(string $directory): void
    {
        if (!is_dir($directory) && !mkdir($directory, 0o700, true) && !is_dir($directory)) {
            throw new BackupFailed('Cannot create the backup directory.');
        }
        chmod($directory, 0o700);
    }

    private function pgDumpMajor(): ?int
    {
        $pgDump = $this->findAny(['pg_dump']);
        if (null === $pgDump) {
            return null;
        }

        try {
            $version = $this->tools->run([$pgDump, '--version'], [], null, 30);
        } catch (BackupFailed) {
            return null;
        }

        return 1 === preg_match('/\(PostgreSQL\)\s+(\d+)/', $version, $match) ? (int) $match[1] : null;
    }

    /**
     * @return list<list<string>>
     */
    private function requiredTools(DatabaseFamily $family): array
    {
        return DatabaseFamily::PostgreSql === $family
            ? [['pg_dump'], ['pg_restore'], ['psql']]
            : [['mariadb-dump', 'mysqldump'], ['mariadb', 'mysql']];
    }

    /**
     * @param list<string> $candidates
     */
    private function tool(array $candidates): string
    {
        return $this->findAny($candidates) ?? throw new BackupFailed(\sprintf('Database tool %s is not installed.', implode(' or ', $candidates)));
    }

    /**
     * @param list<string> $candidates
     */
    private function findAny(array $candidates): ?string
    {
        foreach ($candidates as $candidate) {
            $path = $this->tools->find($candidate);
            if (null !== $path) {
                return $path;
            }
        }

        return null;
    }
}
