<?php

declare(strict_types=1);

namespace Keystead\Backup;

/**
 * A tenant-owned table as backed up and restored: its columns in a fixed
 * order and which of them hold binary data.
 */
final readonly class BackupTable
{
    /**
     * @param list<string>          $columns lower-case column names
     * @param list<string>          $binary  the columns of $columns holding bytes
     * @param list<string>          $orderBy columns the rows are read in (sequence, else the primary key)
     * @param array<string, string> $sql     quoted SQL identifier of each column
     */
    public function __construct(
        public string $name,
        public string $sqlTable,
        public array $columns,
        public array $binary,
        public array $orderBy,
        public array $sql,
    ) {
    }

    public function sqlName(): string
    {
        return $this->sqlTable;
    }

    public function sqlColumn(string $column): string
    {
        return $this->sql[$column] ?? throw new \LogicException(\sprintf('Unknown column %s.%s.', $this->name, $column));
    }

    /**
     * @return array{name: string, columns: list<string>, binary: list<string>}
     */
    public function describe(): array
    {
        return ['name' => $this->name, 'columns' => $this->columns, 'binary' => $this->binary];
    }
}
