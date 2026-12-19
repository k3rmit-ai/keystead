<?php

declare(strict_types=1);

namespace Keystead\Shared\Database;

use Doctrine\DBAL\Connection;
use Doctrine\DBAL\ParameterType;
use Doctrine\DBAL\Platforms\AbstractMySQLPlatform;
use Doctrine\DBAL\Platforms\PostgreSQLPlatform;

/**
 * A named, session-level database lock (GET_LOCK on MySQL/MariaDB,
 * pg_advisory_lock on PostgreSQL). Held until release() or until the
 * connection closes, so a crashed holder never blocks forever.
 *
 * Used to serialise migrations when several containers start at once.
 */
final class AdvisoryLock
{
    private bool $held = false;

    public function __construct(
        private readonly Connection $connection,
        private readonly string $name,
    ) {
        if (1 !== preg_match('/^[a-z0-9_.:-]{1,64}$/D', $name)) {
            throw new \InvalidArgumentException('Invalid lock name.');
        }
    }

    public function acquire(int $timeoutSeconds): bool
    {
        if ($this->held) {
            return true;
        }

        $platform = $this->connection->getDatabasePlatform();
        if ($platform instanceof AbstractMySQLPlatform) {
            $result = $this->connection->fetchOne('SELECT GET_LOCK(?, ?)', [$this->name, $timeoutSeconds]);
            $this->held = 1 === $result || '1' === $result;

            return $this->held;
        }
        if ($platform instanceof PostgreSQLPlatform) {
            $deadline = microtime(true) + $timeoutSeconds;
            do {
                if (true === $this->connection->fetchOne('SELECT pg_try_advisory_lock(?)', [$this->key()], [ParameterType::INTEGER])) {
                    return $this->held = true;
                }
                usleep(200_000);
            } while (microtime(true) < $deadline);

            return false;
        }

        throw new \LogicException('Advisory locks are not supported on '.$platform::class);
    }

    public function release(): void
    {
        if (!$this->held) {
            return;
        }
        $this->held = false;

        if ($this->connection->getDatabasePlatform() instanceof PostgreSQLPlatform) {
            $this->connection->fetchOne('SELECT pg_advisory_unlock(?)', [$this->key()], [ParameterType::INTEGER]);

            return;
        }
        $this->connection->fetchOne('SELECT RELEASE_LOCK(?)', [$this->name]);
    }

    public function isHeld(): bool
    {
        return $this->held;
    }

    /**
     * Stable signed 64-bit key derived from the name.
     */
    private function key(): int
    {
        $unpacked = unpack('J', substr(hash('sha256', 'keystead-lock:'.$this->name, true), 0, 8));
        $value = \is_array($unpacked) ? ($unpacked[1] ?? 0) : 0;

        return \is_int($value) ? $value : 0;
    }
}
