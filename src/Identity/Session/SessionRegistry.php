<?php

declare(strict_types=1);

namespace Keystead\Identity\Session;

use Doctrine\DBAL\Connection;
use Doctrine\DBAL\Platforms\AbstractPlatform;
use Doctrine\DBAL\Types\Types;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Security\SessionGuard;
use Psr\Clock\ClockInterface;
use Symfony\Component\Uid\Uuid;

/**
 * The signed-in sessions of tenant users (ADR 0034), with plain SQL and the
 * user's tenant in every statement. A session counts as active while it is
 * not ended, was active within the absolute session lifetime and was
 * started under the account's current security stamp (a new password, a
 * lock or a role change end every session).
 */
final readonly class SessionRegistry
{
    /** Activity is written at most this often per session. */
    public const int TOUCH_SECONDS = 60;

    public function __construct(
        private Connection $connection,
        private ClockInterface $clock,
    ) {
    }

    public static function stampOf(TenantUser $user): string
    {
        return hash('sha256', 'keystead-session-stamp:'.$user->securityStamp());
    }

    /**
     * Records a new session and returns its id (kept in the session).
     */
    public function start(TenantUser $user, ?string $ip, string $userAgent): string
    {
        $now = $this->clock->now();
        // Old rows of this user are of no use any more.
        $this->connection->executeStatement(
            'DELETE FROM user_sessions WHERE tenant_id = ? AND user_id = ? AND (ended_at IS NOT NULL OR last_seen_at < ?)',
            [$user->tenantId()->value, $user->id(), $now->modify(\sprintf('-%d seconds', SessionGuard::ABSOLUTE_SECONDS))],
            [Types::STRING, Types::STRING, Types::DATETIME_IMMUTABLE],
        );
        $id = Uuid::v7()->toRfc4122();
        $this->connection->insert('user_sessions', [
            'id' => $id,
            'tenant_id' => $user->tenantId()->value,
            'user_id' => $user->id(),
            'stamp' => self::stampOf($user),
            'ip' => null === $ip ? null : substr($ip, 0, 45),
            'user_agent' => mb_substr($userAgent, 0, 255),
            'created_at' => $now,
            'last_seen_at' => $now,
            'ended_at' => null,
        ], ['created_at' => Types::DATETIME_IMMUTABLE, 'last_seen_at' => Types::DATETIME_IMMUTABLE, 'ended_at' => Types::DATETIME_IMMUTABLE]);

        return $id;
    }

    /**
     * Whether the session is still active; notes the activity.
     */
    public function check(TenantUser $user, string $id): bool
    {
        $row = $this->connection->fetchAssociative(
            'SELECT stamp, ended_at, last_seen_at FROM user_sessions WHERE id = ? AND tenant_id = ? AND user_id = ?',
            [$id, $user->tenantId()->value, $user->id()],
        );
        $stamp = false === $row ? null : ($row['stamp'] ?? null);
        if (false === $row || null !== ($row['ended_at'] ?? null) || !\is_string($stamp) || !hash_equals(self::stampOf($user), $stamp)) {
            return false;
        }
        $now = $this->clock->now();
        $this->connection->executeStatement(
            'UPDATE user_sessions SET last_seen_at = ? WHERE id = ? AND tenant_id = ? AND last_seen_at < ?',
            [$now, $id, $user->tenantId()->value, $now->modify(\sprintf('-%d seconds', self::TOUCH_SECONDS))],
            [Types::DATETIME_IMMUTABLE, Types::STRING, Types::STRING, Types::DATETIME_IMMUTABLE],
        );

        return true;
    }

    /**
     * The user's active sessions, most recently active first.
     *
     * @return list<array{id: string, ip: ?string, user_agent: string, created_at: \DateTimeImmutable, last_seen_at: \DateTimeImmutable}>
     */
    public function active(TenantUser $user): array
    {
        $rows = $this->connection->fetchAllAssociative(
            'SELECT id, ip, user_agent, created_at, last_seen_at FROM user_sessions WHERE tenant_id = ? AND user_id = ? AND ended_at IS NULL AND stamp = ? AND last_seen_at >= ? ORDER BY last_seen_at DESC, id DESC',
            [$user->tenantId()->value, $user->id(), self::stampOf($user), $this->clock->now()->modify(\sprintf('-%d seconds', SessionGuard::ABSOLUTE_SECONDS))],
            [Types::STRING, Types::STRING, Types::STRING, Types::DATETIME_IMMUTABLE],
        );
        $platform = $this->connection->getDatabasePlatform();

        $sessions = [];
        foreach ($rows as $row) {
            $id = $row['id'] ?? null;
            $ip = $row['ip'] ?? null;
            $agent = $row['user_agent'] ?? null;
            if (!\is_string($id)) {
                continue;
            }
            $sessions[] = [
                'id' => $id,
                'ip' => \is_string($ip) ? $ip : null,
                'user_agent' => \is_string($agent) ? $agent : '',
                'created_at' => self::date($row['created_at'] ?? null, $platform),
                'last_seen_at' => self::date($row['last_seen_at'] ?? null, $platform),
            ];
        }

        return $sessions;
    }

    /**
     * Ends one session of the user.
     *
     * @return bool whether it was active
     */
    public function end(TenantUser $user, string $id): bool
    {
        return $this->connection->executeStatement(
            'UPDATE user_sessions SET ended_at = ? WHERE id = ? AND tenant_id = ? AND user_id = ? AND ended_at IS NULL',
            [$this->clock->now(), $id, $user->tenantId()->value, $user->id()],
            [Types::DATETIME_IMMUTABLE, Types::STRING, Types::STRING, Types::STRING],
        ) > 0;
    }

    /**
     * Ends every session of the user except $keep.
     *
     * @return int the number of sessions ended
     */
    public function endAll(TenantUser $user, ?string $keep = null): int
    {
        $sql = 'UPDATE user_sessions SET ended_at = ? WHERE tenant_id = ? AND user_id = ? AND ended_at IS NULL';
        $params = [$this->clock->now(), $user->tenantId()->value, $user->id()];
        $types = [Types::DATETIME_IMMUTABLE, Types::STRING, Types::STRING];
        if (null !== $keep) {
            $sql .= ' AND id <> ?';
            $params[] = $keep;
            $types[] = Types::STRING;
        }

        return (int) $this->connection->executeStatement($sql, $params, $types);
    }

    private static function date(mixed $value, AbstractPlatform $platform): \DateTimeImmutable
    {
        $text = \is_string($value) ? $value : '';
        $date = \DateTimeImmutable::createFromFormat($platform->getDateTimeFormatString(), $text);
        if (false !== $date) {
            return $date;
        }
        try {
            return new \DateTimeImmutable($text);
        } catch (\Exception) {
            return new \DateTimeImmutable('@0');
        }
    }
}
