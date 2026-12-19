<?php

declare(strict_types=1);

namespace Keystead\Shared\Database;

use Doctrine\DBAL\Connection;
use Doctrine\DBAL\Platforms\AbstractMySQLPlatform;
use Doctrine\DBAL\Platforms\PostgreSQLPlatform;

/**
 * The connection settings external database tools (dump, restore) need,
 * taken from the DBAL connection so they always match the application's.
 */
final readonly class DatabaseParameters
{
    public function __construct(
        public DatabaseFamily $family,
        public string $database,
        public string $user,
        #[\SensitiveParameter]
        public string $password,
        public ?string $host = null,
        public ?int $port = null,
        public ?string $socket = null,
        public ?string $sslMode = null,
    ) {
        foreach ([$database, $user, $password, $host ?? '', $socket ?? '', $sslMode ?? ''] as $value) {
            if (1 === preg_match('/[\x00-\x1f\x7f]/', $value)) {
                throw new \InvalidArgumentException('Database parameters must not contain control characters.');
            }
        }
        if ('' === $database || '' === $user) {
            throw new \InvalidArgumentException('Database name and user must be set.');
        }
    }

    public static function fromConnection(Connection $connection): self
    {
        $params = $connection->getParams();
        $platform = $connection->getDatabasePlatform();
        $family = match (true) {
            $platform instanceof AbstractMySQLPlatform => DatabaseFamily::MySql,
            $platform instanceof PostgreSQLPlatform => DatabaseFamily::PostgreSql,
            default => throw new \InvalidArgumentException('Unsupported database platform: '.$platform::class),
        };

        return new self(
            $family,
            self::stringParam($params, 'dbname') ?? '',
            self::stringParam($params, 'user') ?? '',
            self::stringParam($params, 'password') ?? '',
            self::stringParam($params, 'host'),
            $params['port'] ?? null,
            self::stringParam($params, 'unix_socket'),
            self::stringParam($params, 'sslmode'),
        );
    }

    /**
     * @return array<string, mixed>
     */
    public function __debugInfo(): array
    {
        return ['family' => $this->family, 'database' => $this->database, 'user' => $this->user, 'password' => '***', 'host' => $this->host, 'port' => $this->port, 'socket' => $this->socket];
    }

    /**
     * @param array<string, mixed> $params
     */
    private static function stringParam(array $params, string $name): ?string
    {
        $value = $params[$name] ?? null;
        if (null === $value || '' === $value) {
            return null;
        }
        if (!\is_string($value)) {
            throw new \InvalidArgumentException(\sprintf('Database parameter "%s" must be a string.', $name));
        }

        return $value;
    }
}
