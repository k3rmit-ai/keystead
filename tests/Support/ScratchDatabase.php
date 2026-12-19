<?php

declare(strict_types=1);

namespace Keystead\Tests\Support;

use Doctrine\DBAL\Connection;
use Doctrine\DBAL\DriverManager;
use Doctrine\DBAL\Platforms\AbstractMySQLPlatform;
use Doctrine\DBAL\Tools\DsnParser;

/**
 * Connections to the scratch database (SCRATCH_DATABASE_URL), which tests
 * may empty at will. Never point it at a database with real data.
 */
final class ScratchDatabase
{
    public static function connect(): Connection
    {
        $url = $_SERVER['SCRATCH_DATABASE_URL'] ?? $_ENV['SCRATCH_DATABASE_URL'] ?? null;
        if (!\is_string($url) || '' === $url) {
            throw new \RuntimeException('SCRATCH_DATABASE_URL is not set.');
        }

        $params = new DsnParser(['mysql' => 'pdo_mysql', 'mariadb' => 'pdo_mysql', 'postgresql' => 'pdo_pgsql', 'postgres' => 'pdo_pgsql', 'pgsql' => 'pdo_pgsql'])->parse($url);

        return DriverManager::getConnection($params);
    }

    /**
     * Drops everything the tests may have created.
     */
    public static function reset(Connection $connection): void
    {
        $platform = $connection->getDatabasePlatform();
        $mysql = $platform instanceof AbstractMySQLPlatform;
        if ($mysql) {
            $connection->executeStatement('SET FOREIGN_KEY_CHECKS = 0');
        }
        foreach ($connection->createSchemaManager()->introspectTableNames() as $table) {
            $connection->executeStatement('DROP TABLE IF EXISTS '.$table->toSQL($platform).($mysql ? '' : ' CASCADE'));
        }
        if ($mysql) {
            $connection->executeStatement('SET FOREIGN_KEY_CHECKS = 1');
        }
    }
}
