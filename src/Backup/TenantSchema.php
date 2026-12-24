<?php

declare(strict_types=1);

namespace Keystead\Backup;

use Doctrine\DBAL\Connection;
use Doctrine\DBAL\Platforms\PostgreSQLPlatform;
use Doctrine\DBAL\Schema\Table;
use Doctrine\DBAL\Types\BinaryType;
use Doctrine\DBAL\Types\BlobType;
use Keystead\Tenancy\TenantDataEraser;

/**
 * The tables a tenant backup contains, read from the live schema: the
 * tenants row first, then every table with a tenant_id column, each after
 * the tables it references (the reverse of TenantDataEraser's order), so a
 * restore can insert them in this order.
 *
 * Left out: user_sessions (sign-ins are not restored; everyone signs in
 * again after a restore) and import_jobs (previews of at most 15 minutes,
 * unreadable without their key).
 */
final readonly class TenantSchema
{
    public const string TENANTS = 'tenants';

    /** Tables with tenant rows that are not backed up. */
    public const array EXCLUDED = ['user_sessions', 'import_jobs'];

    public function __construct(
        private Connection $connection,
        private TenantDataEraser $eraser,
    ) {
    }

    /**
     * @return list<BackupTable> in insert order, the tenants table first
     */
    public function tables(): array
    {
        $byName = [];
        foreach ($this->connection->createSchemaManager()->introspectSchema()->getTables() as $table) {
            $byName[strtolower($table->getObjectName()->getUnqualifiedName()->getValue())] = $table;
        }
        $order = array_reverse(array_map(static fn (array $entry): string => $entry['name'], $this->eraser->tablesInDeletionOrder()));
        $tables = [];
        foreach ([self::TENANTS, ...$order] as $name) {
            if (\in_array($name, self::EXCLUDED, true)) {
                continue;
            }
            $table = $byName[$name] ?? throw new \LogicException(\sprintf('Table %s is missing.', $name));
            $tables[] = $this->describe($name, $table);
        }

        return $tables;
    }

    /**
     * "mysql" (MySQL and MariaDB) or "postgresql": a backup is restored only
     * into the family it was taken from.
     */
    public function database(): string
    {
        return $this->connection->getDatabasePlatform() instanceof PostgreSQLPlatform ? 'postgresql' : 'mysql';
    }

    /**
     * The latest executed migration, which a backup must match to be restored.
     */
    public function version(): string
    {
        $version = $this->connection->fetchOne('SELECT MAX(version) FROM doctrine_migration_versions');

        return \is_string($version) ? $version : '';
    }

    private function describe(string $name, Table $table): BackupTable
    {
        $platform = $this->connection->getDatabasePlatform();
        $columns = [];
        $binary = [];
        $sql = [];
        foreach ($table->getColumns() as $column) {
            $columnName = strtolower($column->getObjectName()->getIdentifier()->getValue());
            $columns[] = $columnName;
            $sql[$columnName] = $column->getObjectName()->toSQL($platform);
            $type = $column->getType();
            if ($type instanceof BinaryType || $type instanceof BlobType) {
                $binary[] = $columnName;
            }
        }
        foreach ($table->getForeignKeys() as $foreignKey) {
            if (strtolower($foreignKey->getReferencedTableName()->getUnqualifiedName()->getValue()) === $name) {
                // Rows would have to be inserted parents first; no table needs that yet.
                throw new \LogicException(\sprintf('Table %s references itself; tenant backups do not support that yet.', $name));
            }
        }
        if (\in_array('sequence', $columns, true)) {
            $orderBy = ['sequence'];
        } else {
            $orderBy = array_map(
                static fn ($column): string => strtolower($column->getIdentifier()->getValue()),
                $table->getPrimaryKeyConstraint()?->getColumnNames() ?? [],
            );
        }

        return new BackupTable($name, $table->getObjectName()->toSQL($platform), $columns, $binary, [] === $orderBy ? [$columns[0]] : $orderBy, $sql);
    }
}
