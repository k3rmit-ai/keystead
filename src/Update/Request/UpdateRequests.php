<?php

declare(strict_types=1);

namespace Keystead\Update\Request;

use Doctrine\DBAL\Connection;
use Keystead\Update\Source\UpdateChannel;
use Keystead\Update\Version;
use Psr\Clock\ClockInterface;
use Symfony\Component\Lock\LockFactory;
use Symfony\Component\Uid\Uuid;

/**
 * Update requests (table update_requests, platform-wide; ADR 0029).
 *
 * The web server writes requests and cancels pending ones; the deploy
 * user's run claims a due request (pending → running, atomically) and
 * records progress and outcome. At most one request is active (pending or
 * running) at a time.
 */
final readonly class UpdateRequests
{
    private const int MESSAGE_MAX = 1000;

    public function __construct(
        private Connection $connection,
        private LockFactory $locks,
        private ClockInterface $clock,
    ) {
    }

    /**
     * @param \DateTimeImmutable $expiresAt not started by then, the request expires (the administrator's
     *                                      confirmation was for this time, e.g. one maintenance window)
     *
     * @throws UpdateRequestRefused when another request is pending or running
     */
    public function request(Version $version, UpdateChannel $channel, Version $installed, \DateTimeImmutable $notBefore, \DateTimeImmutable $expiresAt, string $adminId, string $adminLabel): UpdateRequest
    {
        if (!$version->isNewerThan($installed)) {
            throw new UpdateRequestRefused(UpdateRequestRefused::NOT_NEWER);
        }
        $lock = $this->locks->createLock('keystead.update_request', 30);
        $lock->acquire(true);
        try {
            if (null !== $this->active()) {
                throw new UpdateRequestRefused(UpdateRequestRefused::ACTIVE);
            }
            $id = Uuid::v7()->toRfc4122();
            $this->connection->insert('update_requests', [
                'id' => $id,
                'version' => $version->toString(),
                'channel' => $channel->value,
                'installed_version' => $installed->toString(),
                'status' => UpdateRequestStatus::Pending->value,
                'requested_by' => $adminId,
                'requested_by_label' => mb_substr($adminLabel, 0, 190),
                'requested_at' => self::utc($this->clock->now()),
                'not_before' => self::utc($notBefore),
                'expires_at' => self::utc($expiresAt),
            ]);
        } finally {
            $lock->release();
        }

        return $this->find($id) ?? throw new \LogicException('The update request was not stored.');
    }

    public function find(string $id): ?UpdateRequest
    {
        $row = $this->connection->fetchAssociative('SELECT * FROM update_requests WHERE id = ?', [$id]);

        return false === $row ? null : UpdateRequest::fromRow($row);
    }

    /**
     * The pending or running request, if any.
     *
     * @phpstan-impure
     */
    public function active(): ?UpdateRequest
    {
        $row = $this->connection->fetchAssociative(
            'SELECT * FROM update_requests WHERE status IN (?, ?) ORDER BY requested_at ASC',
            [UpdateRequestStatus::Pending->value, UpdateRequestStatus::Running->value],
        );

        return false === $row ? null : UpdateRequest::fromRow($row);
    }

    /**
     * @return list<UpdateRequest> newest first
     */
    public function recent(int $limit = 10): array
    {
        $rows = $this->connection->createQueryBuilder()
            ->select('*')->from('update_requests')
            ->orderBy('requested_at', 'DESC')
            ->setMaxResults(max(1, min($limit, 100)))
            ->fetchAllAssociative();

        return array_values(array_map(UpdateRequest::fromRow(...), $rows));
    }

    /**
     * @return bool false when the request was no longer pending
     */
    public function cancel(string $id): bool
    {
        return 1 === $this->connection->executeStatement(
            'UPDATE update_requests SET status = ?, finished_at = ? WHERE id = ? AND status = ?',
            [UpdateRequestStatus::Cancelled->value, self::utc($this->clock->now()), $id, UpdateRequestStatus::Pending->value],
        );
    }

    /**
     * Claims the oldest due request for this run (pending → running).
     * Only one run can win a request. Requests whose time has passed
     * expire instead.
     *
     * @phpstan-impure
     */
    public function claimDue(): ?UpdateRequest
    {
        $now = self::utc($this->clock->now());
        $this->connection->executeStatement(
            'UPDATE update_requests SET status = ?, finished_at = ?, message = ? WHERE status = ? AND expires_at < ?',
            [UpdateRequestStatus::Failed->value, $now, 'The request expired before the update could start; request it again.', UpdateRequestStatus::Pending->value, $now],
        );
        $id = $this->connection->fetchOne(
            'SELECT id FROM update_requests WHERE status = ? AND not_before <= ? ORDER BY requested_at ASC',
            [UpdateRequestStatus::Pending->value, $now],
        );
        if (!\is_string($id)) {
            return null;
        }
        $claimed = $this->connection->executeStatement(
            'UPDATE update_requests SET status = ?, started_at = ?, step = ? WHERE id = ? AND status = ?',
            [UpdateRequestStatus::Running->value, $now, 'claimed', $id, UpdateRequestStatus::Pending->value],
        );

        return 1 === $claimed ? $this->find($id) : null;
    }

    /**
     * Marks requests still running from an earlier run as failed. Called
     * at the start of every run: systemd starts one run at a time, so a
     * running request found then belongs to a run that died.
     *
     * @return int number of requests marked
     */
    public function failInterrupted(): int
    {
        return (int) $this->connection->executeStatement(
            'UPDATE update_requests SET status = ?, finished_at = ?, message = ? WHERE status = ?',
            [UpdateRequestStatus::Failed->value, self::utc($this->clock->now()), 'The update run stopped without a result; an interrupted update was rolled back.', UpdateRequestStatus::Running->value],
        );
    }

    /**
     * Puts a claimed request back (another update held the lock).
     */
    public function requeue(string $id): void
    {
        $this->connection->executeStatement(
            'UPDATE update_requests SET status = ?, started_at = NULL, step = NULL WHERE id = ? AND status = ?',
            [UpdateRequestStatus::Pending->value, $id, UpdateRequestStatus::Running->value],
        );
    }

    public function progress(string $id, string $step): void
    {
        $this->connection->executeStatement(
            'UPDATE update_requests SET step = ? WHERE id = ? AND status = ?',
            [mb_substr($step, 0, 64), $id, UpdateRequestStatus::Running->value],
        );
    }

    public function finish(string $id, UpdateRequestStatus $status, ?string $message): void
    {
        if ($status->isActive()) {
            throw new \InvalidArgumentException('A finished request is not active.');
        }
        $this->connection->executeStatement(
            'UPDATE update_requests SET status = ?, finished_at = ?, message = ? WHERE id = ? AND status = ?',
            [$status->value, self::utc($this->clock->now()), null === $message ? null : mb_substr($message, 0, self::MESSAGE_MAX), $id, UpdateRequestStatus::Running->value],
        );
    }

    private static function utc(\DateTimeImmutable $time): string
    {
        return $time->setTimezone(new \DateTimeZone('UTC'))->format('Y-m-d H:i:s');
    }
}
