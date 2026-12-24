<?php

declare(strict_types=1);

namespace Keystead\Backup;

use Doctrine\DBAL\Connection;
use Doctrine\DBAL\ParameterType;
use Doctrine\DBAL\TransactionIsolationLevel;
use Keystead\Crypto\SecretStream;
use Keystead\Tenancy\Domain\TenantId;
use Psr\Clock\ClockInterface;
use Symfony\Component\DependencyInjection\Attribute\Autowire;

/**
 * Writes the backup of one tenant (ADR 0042): every row of the tenant,
 * read in one REPEATABLE READ transaction so the backup is a consistent
 * snapshot, encrypted as a secretstream under a fresh file key. Rows are
 * read in small batches, so attachments do not have to fit in memory
 * together. The file appears under its final name only when complete.
 */
final readonly class TenantBackupWriter
{
    private const int BATCH_ROWS = 200;
    private const int BATCH_ROWS_BINARY = 4;
    private const int MESSAGE_BYTES = 1048576;

    public function __construct(
        private Connection $connection,
        private TenantSchema $schema,
        private BackupKey $keys,
        private ClockInterface $clock,
        #[Autowire('%kernel.project_dir%')]
        private string $projectDir,
    ) {
    }

    public function create(TenantId $tenant, string $directory): BackupResult
    {
        // Group-writable: the worker (web user) and the deploy user's commands both write here.
        if (!is_dir($directory)) {
            if (!@mkdir($directory, 0o770, true) && !is_dir($directory)) {
                throw new \RuntimeException(\sprintf('Cannot create %s.', $directory));
            }
            @chmod($directory, 0o2770);
        }
        $now = $this->clock->now()->setTimezone(new \DateTimeZone('UTC'));
        $createdAt = $now->format('Y-m-d\TH:i:s\Z');
        $name = \sprintf('keystead-tenant-%s-%s-%s%s', $tenant->value, $now->format('YmdHis'), bin2hex(random_bytes(4)), BackupFile::EXTENSION);
        $path = rtrim($directory, '/').'/'.$name;
        $partial = rtrim($directory, '/').'/.'.$name.'.partial';

        $handle = @fopen($partial, 'x');
        if (false === $handle) {
            throw new \RuntimeException(\sprintf('Cannot create %s.', $partial));
        }
        chmod($partial, 0o640);
        try {
            [$counts, $header, $prefix] = $this->write($handle, $tenant, $createdAt);
            fflush($handle);
            fsync($handle);
            fclose($handle);
            $handle = null;
            if (!rename($partial, $path)) {
                throw new \RuntimeException(\sprintf('Cannot rename %s.', $partial));
            }
        } catch (\Throwable $e) {
            if (null !== $handle) {
                fclose($handle);
            }
            @unlink($partial);
            throw $e;
        }

        return new BackupResult($path, $header, $prefix, $counts, (int) filesize($path));
    }

    /**
     * @param resource $handle
     *
     * @return array{array<string, int>, BackupHeader, string}
     */
    private function write($handle, TenantId $tenant, string $createdAt): array
    {
        [$fileKey, $rootKeyId, $wrapped] = $this->keys->create($tenant->value, $createdAt);
        $stream = SecretStream::encryptor($fileKey);
        $tables = $this->schema->tables();
        $header = new BackupHeader(
            $tenant->value,
            $createdAt,
            $this->keysteadVersion(),
            $this->schema->version(),
            $this->schema->database(),
            $rootKeyId,
            $wrapped,
            $stream->header,
        );
        $headerBytes = BackupFile::writeHeader($handle, $header);
        BackupFile::writeFrame($handle, $stream->push(self::json([
            'type' => 'manifest',
            'tables' => array_map(static fn (BackupTable $t): array => $t->describe(), $tables),
        ]), false, $headerBytes));

        $isolation = $this->connection->getTransactionIsolation();
        $this->connection->setTransactionIsolation(TransactionIsolationLevel::REPEATABLE_READ);
        $this->connection->beginTransaction();
        $counts = [];
        $prefix = '';
        try {
            foreach ($tables as $table) {
                $counts[$table->name] = 0;
                $batch = [];
                $batchBytes = 0;
                foreach ($this->rows($table, $tenant) as $row) {
                    if (TenantSchema::TENANTS === $table->name) {
                        $prefix = \is_string($row['prefix'] ?? null) ? $row['prefix'] : '';
                    }
                    $encoded = [];
                    foreach ($table->columns as $column) {
                        $encoded[] = BackupFile::encodeValue($row[$column] ?? null, \in_array($column, $table->binary, true));
                    }
                    $batch[] = $encoded;
                    $batchBytes += \strlen(self::json($encoded));
                    ++$counts[$table->name];
                    if ($batchBytes >= self::MESSAGE_BYTES || \count($batch) >= self::BATCH_ROWS) {
                        BackupFile::writeFrame($handle, $stream->push(self::json(['type' => 'rows', 'table' => $table->name, 'rows' => $batch])));
                        $batch = [];
                        $batchBytes = 0;
                    }
                }
                if ([] !== $batch) {
                    BackupFile::writeFrame($handle, $stream->push(self::json(['type' => 'rows', 'table' => $table->name, 'rows' => $batch])));
                }
            }
        } finally {
            $this->connection->rollBack();
            $this->connection->setTransactionIsolation($isolation);
        }
        if (1 !== ($counts[TenantSchema::TENANTS] ?? 0)) {
            throw new \RuntimeException(\sprintf('Tenant %s does not exist.', $tenant->value));
        }
        BackupFile::writeFrame($handle, $stream->push(self::json(['type' => 'end', 'counts' => $counts]), true));

        return [$counts, $header, $prefix];
    }

    /**
     * Rows of a table for the tenant in batches, by the single ordering
     * column (keyset pagination: no large buffered result sets).
     *
     * @return \Generator<int, array<string, mixed>>
     */
    private function rows(BackupTable $table, TenantId $tenant): \Generator
    {
        if (1 !== \count($table->orderBy)) {
            throw new \LogicException(\sprintf('Table %s has no single ordering column.', $table->name));
        }
        $order = $table->orderBy[0];
        $filter = TenantSchema::TENANTS === $table->name ? 'id' : 'tenant_id';
        $limit = [] === $table->binary ? self::BATCH_ROWS : self::BATCH_ROWS_BINARY;
        $columns = implode(', ', array_map($table->sqlColumn(...), $table->columns));
        $last = null;
        while (true) {
            $sql = \sprintf('SELECT %s FROM %s WHERE %s = ?', $columns, $table->sqlName(), $table->sqlColumn($filter));
            $params = [$tenant->value];
            $types = [ParameterType::STRING];
            if (null !== $last) {
                $sql .= \sprintf(' AND %s > ?', $table->sqlColumn($order));
                $params[] = $last;
                $types[] = \is_int($last) ? ParameterType::INTEGER : ParameterType::STRING;
            }
            $sql .= \sprintf(' ORDER BY %s', $table->sqlColumn($order));
            $sql = $this->connection->getDatabasePlatform()->modifyLimitQuery($sql, $limit);
            $rows = $this->connection->fetchAllAssociative($sql, $params, $types);
            foreach ($rows as $row) {
                $row = array_change_key_case($row, \CASE_LOWER);
                $last = $row[$order] ?? null;
                if (!\is_int($last) && !\is_string($last)) {
                    throw new \LogicException(\sprintf('Table %s has a row without %s.', $table->name, $order));
                }
                yield $row;
            }
            if (\count($rows) < $limit) {
                return;
            }
        }
    }

    private function keysteadVersion(): string
    {
        $version = @file_get_contents($this->projectDir.'/version.txt');

        return \is_string($version) ? trim($version) : 'unknown';
    }

    /**
     * @param array<mixed> $value
     */
    private static function json(array $value): string
    {
        return json_encode($value, \JSON_THROW_ON_ERROR | \JSON_UNESCAPED_SLASHES | \JSON_UNESCAPED_UNICODE | \JSON_PRESERVE_ZERO_FRACTION);
    }
}
