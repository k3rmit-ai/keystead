<?php

declare(strict_types=1);

namespace Keystead\Shared\Database;

use Doctrine\Bundle\DoctrineBundle\Attribute\AsMiddleware;
use Doctrine\DBAL\Driver;
use Doctrine\DBAL\Driver\Connection as DriverConnection;
use Doctrine\DBAL\Driver\Middleware;
use Doctrine\DBAL\Driver\Middleware\AbstractDriverMiddleware;

/**
 * Adds the TLS options of DatabaseTls to pdo_mysql connections when
 * KEYSTEAD_DATABASE_TLS_CA is set; other drivers are left alone.
 */
#[AsMiddleware]
final readonly class MysqlTlsMiddleware implements Middleware
{
    public function __construct(private DatabaseTls $tls)
    {
    }

    public function wrap(Driver $driver): Driver
    {
        if (!$this->tls->enabled()) {
            return $driver;
        }
        $tls = $this->tls;

        return new class($driver, $tls) extends AbstractDriverMiddleware {
            public function __construct(Driver $driver, private readonly DatabaseTls $tls)
            {
                parent::__construct($driver);
            }

            public function connect(#[\SensitiveParameter] array $params): DriverConnection
            {
                if ('pdo_mysql' === ($params['driver'] ?? null)) {
                    $options = $params['driverOptions'] ?? [];
                    $params['driverOptions'] = $this->tls->mysqlDriverOptions() + $options;
                }

                return parent::connect($params);
            }
        };
    }
}
