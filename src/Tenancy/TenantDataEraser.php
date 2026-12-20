<?php

declare(strict_types=1);

namespace Keystead\Tenancy;

use Doctrine\DBAL\Connection;
use Keystead\Tenancy\Domain\TenantId;

/**
 * Deletes every row of a tenant, table by table, before the tenant row
 * itself is deleted.
 *
 * Every tenant-owned table has a foreign key to tenants(id) with ON DELETE
 * CASCADE, and that stays the second line of defence. But cascades alone
 * are not reliable everywhere: MySQL 9.x leaves rows behind, without an
 * error, when a table is reached through two cascade paths (for example
 * folders via tenants directly and via users). So the rows are deleted
 * explicitly, children before the tables they reference.
 *
 * The tables are read from the live schema, so a module adding a
 * tenant-owned table needs no change here.
 */
final readonly class TenantDataEraser
{
    private const string TENANT_COLUMN = 'tenant_id';

    public function __construct(private Connection $connection)
    {
    }

    /**
     * Must run inside the transaction that deletes the tenant row.
     */
    public function erase(TenantId $tenant): void
    {
        $platform = $this->connection->getDatabasePlatform();
        foreach ($this->tablesInDeletionOrder() as $table) {
            $this->connection->executeStatement(
                \sprintf('DELETE FROM %s WHERE %s = ?', $table['sql'], $platform->quoteSingleIdentifier(self::TENANT_COLUMN)),
                [$tenant->value],
            );
        }
    }

    /**
     * Tables with a tenant_id column, each before every table it references.
     *
     * @return list<array{name: string, sql: string}>
     *
     * @throws \LogicException when the foreign keys between them form a cycle
     */
    public function tablesInDeletionOrder(): array
    {
        $platform = $this->connection->getDatabasePlatform();
        $tables = [];
        $references = [];
        foreach ($this->connection->createSchemaManager()->introspectSchema()->getTables() as $table) {
            $name = strtolower($table->getObjectName()->getUnqualifiedName()->getValue());
            if ('tenants' === $name || !$table->hasColumn(self::TENANT_COLUMN)) {
                continue;
            }
            $tables[$name] = ['name' => $name, 'sql' => $table->getObjectName()->toSQL($platform)];
            $references[$name] = [];
            foreach ($table->getForeignKeys() as $foreignKey) {
                $referenced = strtolower($foreignKey->getReferencedTableName()->getUnqualifiedName()->getValue());
                if ($referenced !== $name) {
                    $references[$name][$referenced] = true;
                }
            }
        }
        ksort($tables);

        // Repeatedly take the tables no remaining table references.
        $ordered = [];
        while ([] !== $tables) {
            $free = array_filter(
                $tables,
                static function (array $entry, string $candidate) use ($tables, $references): bool {
                    foreach (array_keys($tables) as $other) {
                        if ($other !== $candidate && isset($references[$other][$candidate])) {
                            return false;
                        }
                    }

                    return true;
                },
                \ARRAY_FILTER_USE_BOTH,
            );
            if ([] === $free) {
                throw new \LogicException('Foreign keys between tenant-owned tables form a cycle: '.implode(', ', array_keys($tables)));
            }
            foreach ($free as $name => $entry) {
                $ordered[] = $entry;
                unset($tables[$name]);
            }
        }

        return $ordered;
    }
}
