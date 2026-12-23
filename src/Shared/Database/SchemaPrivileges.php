<?php

declare(strict_types=1);

namespace Keystead\Shared\Database;

use Doctrine\DBAL\Connection;
use Doctrine\DBAL\Platforms\AbstractMySQLPlatform;
use Doctrine\DBAL\Platforms\PostgreSQLPlatform;

/**
 * Whether the account of a connection may change the schema (ASVS
 * V13.2.2): true, false, or null when it cannot be told (for example
 * privileges granted through MySQL roles). Used to warn platform
 * administrators whose web server still connects with the migration account.
 */
final readonly class SchemaPrivileges
{
    /** Privileges that change the schema; ALL includes them. */
    private const array DDL = ['ALL', 'ALL PRIVILEGES', 'CREATE', 'ALTER', 'DROP', 'INDEX', 'REFERENCES', 'CREATE VIEW', 'TRIGGER'];

    public function __construct(private Connection $connection)
    {
    }

    public function canChangeSchema(): ?bool
    {
        try {
            $platform = $this->connection->getDatabasePlatform();

            return match (true) {
                $platform instanceof AbstractMySQLPlatform => $this->mysql(),
                $platform instanceof PostgreSQLPlatform => $this->postgresql(),
                default => null,
            };
        } catch (\Throwable) {
            return null;
        }
    }

    private function mysql(): ?bool
    {
        $database = $this->connection->fetchOne('SELECT DATABASE()');
        if (!\is_string($database) || '' === $database) {
            return null;
        }
        $roles = false;
        foreach ($this->connection->fetchFirstColumn('SHOW GRANTS') as $grant) {
            if (!\is_string($grant)) {
                continue;
            }
            if (1 !== preg_match('/^GRANT (.+?) ON (\S+) TO /', $grant, $match)) {
                $roles = $roles || str_starts_with($grant, 'GRANT ');
                continue;
            }
            if (!self::coversDatabase($match[2], $database)) {
                continue;
            }
            foreach (explode(',', $match[1]) as $privilege) {
                if (\in_array(strtoupper(trim($privilege)), self::DDL, true)) {
                    return true;
                }
            }
        }

        return $roles ? null : false;
    }

    /**
     * "*.*", "`keystead`.*" or a pattern such as "`keystead\_%`.*".
     */
    private static function coversDatabase(string $scope, string $database): bool
    {
        if ('*.*' === $scope) {
            return true;
        }
        if (1 !== preg_match('/^`((?:[^`]|``)+)`\.\*$/', $scope, $match)) {
            return false;
        }
        $pattern = str_replace('``', '`', $match[1]);
        $regex = '';
        $length = \strlen($pattern);
        for ($i = 0; $i < $length; ++$i) {
            $c = $pattern[$i];
            if ('\\' === $c && $i + 1 < $length) {
                $regex .= preg_quote($pattern[++$i], '/');
            } elseif ('%' === $c) {
                $regex .= '.*';
            } elseif ('_' === $c) {
                $regex .= '.';
            } else {
                $regex .= preg_quote($c, '/');
            }
        }

        return 1 === preg_match('/^'.$regex.'$/Ds', $database);
    }

    private function postgresql(): bool
    {
        $row = $this->connection->fetchAssociative(
            "SELECT r.rolsuper AS superuser,
                    has_schema_privilege(current_user, current_schema(), 'CREATE') AS can_create,
                    EXISTS (SELECT 1 FROM pg_tables t WHERE t.schemaname = current_schema() AND t.tableowner = current_user) AS owns_tables
               FROM pg_roles r WHERE r.rolname = current_user",
        );
        if (false === $row) {
            return true;
        }
        foreach ($row as $value) {
            if (true === $value || 't' === $value || 1 === $value || '1' === $value) {
                return true;
            }
        }

        return false;
    }
}
