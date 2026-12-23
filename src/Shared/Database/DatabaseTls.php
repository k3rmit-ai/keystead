<?php

declare(strict_types=1);

namespace Keystead\Shared\Database;

use Symfony\Component\DependencyInjection\Attribute\Autowire;

/**
 * TLS with certificate and host name verification for MySQL/MariaDB
 * (ASVS V12.3.1). Enabled by KEYSTEAD_DATABASE_TLS_CA, the path of the CA
 * certificate(s) that signed the server certificate; then the application
 * (MysqlTlsMiddleware) and the backup tools refuse unencrypted connections
 * and certificates that do not match the host in DATABASE_URL.
 * PostgreSQL is configured in DATABASE_URL itself (sslmode, sslrootcert).
 */
final readonly class DatabaseTls
{
    public function __construct(
        #[Autowire('%env(KEYSTEAD_DATABASE_TLS_CA)%')]
        private string $caFile,
    ) {
    }

    public function enabled(): bool
    {
        return '' !== trim($this->caFile);
    }

    /**
     * @throws \RuntimeException when enabled but the file cannot be read
     */
    public function caFile(): string
    {
        $file = trim($this->caFile);
        if (!is_file($file) || !is_readable($file)) {
            throw new \RuntimeException(\sprintf('KEYSTEAD_DATABASE_TLS_CA: cannot read "%s".', $file));
        }

        return $file;
    }

    /**
     * PDO options for pdo_mysql.
     *
     * @return array<int, string|bool>
     */
    public function mysqlDriverOptions(): array
    {
        return [
            \Pdo\Mysql::ATTR_SSL_CA => $this->caFile(),
            \Pdo\Mysql::ATTR_SSL_VERIFY_SERVER_CERT => true,
        ];
    }

    /**
     * Options for the MariaDB client tools (mariadb, mariadb-dump) or, with
     * $mariadb false, for Oracle's mysql and mysqldump.
     *
     * @return list<string>
     */
    public function mysqlToolOptions(bool $mariadb): array
    {
        $ca = '--ssl-ca='.$this->caFile();

        return $mariadb ? ['--ssl', $ca, '--ssl-verify-server-cert'] : ['--ssl-mode=VERIFY_IDENTITY', $ca];
    }
}
