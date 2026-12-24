<?php

declare(strict_types=1);

namespace Keystead\Backup;

use Doctrine\DBAL\Connection;
use Doctrine\DBAL\ParameterType;
use Doctrine\ORM\EntityManagerInterface;
use Keystead\Audit\Actor;
use Keystead\Audit\AuditChainVerifier;
use Keystead\Audit\AuditTrail;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\TenantId;
use Keystead\Tenancy\Key\TenantKeys;
use Keystead\Tenancy\TenantDataEraser;

/**
 * Replaces a tenant with the content of one of its backups (ADR 0042).
 *
 * The file is checked completely first (BackupVerifier); only an intact
 * backup of the same database family and schema version is restored. In
 * one transaction the tenant row is locked (concurrent requests of the
 * tenant wait), all its rows are deleted, the backup's rows are inserted
 * and the restored audit chain is checked in the database; any failure
 * rolls everything back. Sessions are not restored: everyone signs in
 * again. The restore is recorded in the platform chain and, continuing
 * the restored chain, in the tenant's chain.
 */
final readonly class TenantRestore
{
    public function __construct(
        private Connection $connection,
        private BackupKey $keys,
        private BackupVerifier $verifier,
        private TenantSchema $schema,
        private TenantDataEraser $eraser,
        private AuditChainVerifier $chains,
        private AuditTrail $audit,
        private TenantContext $context,
        private TenantKeys $tenantKeys,
        private EntityManagerInterface $entityManager,
    ) {
    }

    /**
     * @throws RestoreRefused
     */
    public function restore(string $path, Actor $actor): BackupReport
    {
        $report = $this->verifier->verify($path);
        if (!$report->intact()) {
            throw new RestoreRefused('The backup is not intact: '.implode(' ', $report->problems));
        }
        if (!$report->restorable() || null === $report->header) {
            throw new RestoreRefused(implode(' ', $report->notes));
        }
        $header = $report->header;
        $tenant = TenantId::fromString($header->tenantId);
        $tables = [];
        foreach ($this->schema->tables() as $table) {
            $tables[$table->name] = $table;
        }

        $this->connection->transactional(function () use ($path, $tenant, $tables, $report): void {
            // Rows referencing the tenant wait for this lock, so nothing of the tenant changes meanwhile.
            $exists = false !== $this->connection->createQueryBuilder()
                ->select('id')->from('tenants')->where('id = :id')->setParameter('id', $tenant->value)
                ->forUpdate()->fetchOne();
            $taken = $this->connection->fetchOne('SELECT id FROM tenants WHERE prefix = ? AND id <> ?', [$report->prefix, $tenant->value]);
            if (false !== $taken) {
                throw new RestoreRefused(\sprintf('Another tenant uses the prefix %s now.', $report->prefix));
            }
            if ($exists) {
                $this->eraser->erase($tenant);
            }
            new BackupReader($path, $this->keys)->read(
                static function (): void {
                },
                function (string $name, array $rows) use ($tables, $exists): void {
                    $table = $tables[$name] ?? throw new RestoreRefused(\sprintf('Unknown table %s.', $name));
                    foreach ($rows as $values) {
                        $row = array_combine($table->columns, $values);
                        if (TenantSchema::TENANTS === $name && $exists) {
                            $this->update($table, $row);
                        } else {
                            $this->insert($table, $row);
                        }
                    }
                },
            );
            $chain = $this->chains->verifyTenant($tenant->value);
            if (!$chain->intact()) {
                throw new RestoreRefused('The restored audit chain is not intact: '.$chain->problem);
            }
        });

        $this->tenantKeys->reset();
        $this->entityManager->clear();
        $context = ['prefix' => $report->prefix, 'backup_created_at' => $header->createdAt, 'file' => basename($path)];
        $this->audit->recordPlatformEvent('tenant.restored', $actor, $context, 'tenant', $tenant->value);
        $this->context->runAs($tenant, fn () => $this->audit->recordTenantEvent('tenant.restored', $actor, $context, 'tenant', $tenant->value));

        return $report;
    }

    /**
     * @param array<string, string|int|float|bool|null> $row
     */
    private function insert(BackupTable $table, array $row): void
    {
        $columns = [];
        $placeholders = [];
        $params = [];
        $types = [];
        foreach ($row as $column => $value) {
            $columns[] = $table->sqlColumn($column);
            $placeholders[] = '?';
            $params[] = $value;
            $types[] = self::type($table, $column, $value);
        }
        $this->connection->executeStatement(
            \sprintf('INSERT INTO %s (%s) VALUES (%s)', $table->sqlName(), implode(', ', $columns), implode(', ', $placeholders)),
            $params,
            $types,
        );
    }

    /**
     * @param array<string, string|int|float|bool|null> $row
     */
    private function update(BackupTable $table, array $row): void
    {
        $assignments = [];
        $params = [];
        $types = [];
        foreach ($row as $column => $value) {
            if ('id' === $column) {
                continue;
            }
            $assignments[] = $table->sqlColumn($column).' = ?';
            $params[] = $value;
            $types[] = self::type($table, $column, $value);
        }
        $params[] = $row['id'] ?? null;
        $types[] = ParameterType::STRING;
        $this->connection->executeStatement(
            \sprintf('UPDATE %s SET %s WHERE %s = ?', $table->sqlName(), implode(', ', $assignments), $table->sqlColumn('id')),
            $params,
            $types,
        );
    }

    private static function type(BackupTable $table, string $column, mixed $value): ParameterType
    {
        return match (true) {
            null === $value => ParameterType::NULL,
            \in_array($column, $table->binary, true) => ParameterType::LARGE_OBJECT,
            \is_bool($value) => ParameterType::BOOLEAN,
            \is_int($value) => ParameterType::INTEGER,
            default => ParameterType::STRING,
        };
    }
}
