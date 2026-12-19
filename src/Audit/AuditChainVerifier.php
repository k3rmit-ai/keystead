<?php

declare(strict_types=1);

namespace Keystead\Audit;

use Doctrine\DBAL\Connection;

/**
 * Recomputes a chain from the stored rows: sequence numbers start at 1
 * without gaps, every event links to its predecessor's hash, every stored
 * hash matches its fields, and the head row matches the last event.
 *
 * This detects any change to, removal of or insertion into the chain made
 * without recomputing all later hashes. Someone with write access to the
 * database can recompute them; compare the head hash with a copy kept
 * elsewhere (and, later, with the SIEM) to detect that.
 */
final readonly class AuditChainVerifier
{
    private const int BATCH = 1000;

    public function __construct(private Connection $connection)
    {
    }

    public function verifyPlatform(): ChainVerification
    {
        return $this->verify(AuditTrail::PLATFORM_CHAIN, 'platform_audit_events', null);
    }

    public function verifyTenant(string $tenantId): ChainVerification
    {
        return $this->verify($tenantId, 'audit_events', $tenantId);
    }

    private function verify(string $chain, string $table, ?string $tenantId): ChainVerification
    {
        $previous = AuditRecord::genesis($chain);
        $expected = 1;

        while (true) {
            $query = $this->connection->createQueryBuilder()
                ->select('*')
                ->from($table)
                ->where('sequence >= :from')
                ->orderBy('sequence', 'ASC')
                ->setMaxResults(self::BATCH)
                ->setParameter('from', $expected);
            if (null !== $tenantId) {
                $query->andWhere('tenant_id = :tenant')->setParameter('tenant', $tenantId);
            }
            $rows = $query->fetchAllAssociative();

            foreach ($rows as $row) {
                $sequence = self::int($row['sequence'] ?? null);
                if ($sequence !== $expected) {
                    return new ChainVerification($chain, $expected - 1, $previous, \sprintf('Event %d is missing.', $expected), $expected);
                }
                $record = new AuditRecord(
                    chain: $chain,
                    sequence: $sequence,
                    previousHash: self::string($row['previous_hash'] ?? null),
                    occurredAt: substr(self::string($row['occurred_at'] ?? null), 0, 19),
                    actorType: self::string($row['actor_type'] ?? null),
                    actorId: self::nullableString($row['actor_id'] ?? null),
                    actorLabel: self::string($row['actor_label'] ?? null),
                    action: self::string($row['action'] ?? null),
                    subjectType: self::nullableString($row['subject_type'] ?? null),
                    subjectId: self::nullableString($row['subject_id'] ?? null),
                    ip: self::nullableString($row['ip'] ?? null),
                    context: self::string($row['context'] ?? null),
                );
                try {
                    $computed = $record->hash();
                } catch (\JsonException) {
                    return new ChainVerification($chain, $sequence - 1, $previous, \sprintf('Event %d was modified (invalid text).', $sequence), $sequence);
                }
                if (!hash_equals($previous, $record->previousHash)) {
                    return new ChainVerification($chain, $sequence - 1, $previous, \sprintf('Event %d does not link to event %d.', $sequence, $sequence - 1), $sequence);
                }
                $hash = self::string($row['hash'] ?? null);
                if (!hash_equals($computed, $hash)) {
                    return new ChainVerification($chain, $sequence - 1, $previous, \sprintf('Event %d was modified.', $sequence), $sequence);
                }
                $previous = $hash;
                ++$expected;
            }

            if (\count($rows) < self::BATCH) {
                break;
            }
        }

        $events = $expected - 1;
        $head = $this->connection->fetchAssociative('SELECT last_sequence, last_hash FROM audit_chain_heads WHERE chain_id = ?', [$chain]);
        if (false === $head) {
            return 0 === $events
                ? new ChainVerification($chain, 0, $previous)
                : new ChainVerification($chain, $events, $previous, 'The chain head is missing.');
        }
        if (self::int($head['last_sequence'] ?? null) !== $events || !hash_equals($previous, self::string($head['last_hash'] ?? null))) {
            return new ChainVerification($chain, $events, $previous, \sprintf('The chain head (event %s) does not match the last event (%d); events were removed from the end.', (string) self::int($head['last_sequence'] ?? null), $events), $events + 1);
        }

        return new ChainVerification($chain, $events, $previous);
    }

    /**
     * The stored hash of event $sequence of a chain, to compare with an
     * anchor noted earlier; null when there is no such event.
     */
    public function storedHash(string $chain, int $sequence): ?string
    {
        $hash = AuditTrail::PLATFORM_CHAIN === $chain
            ? $this->connection->fetchOne('SELECT hash FROM platform_audit_events WHERE sequence = ?', [$sequence])
            : $this->connection->fetchOne('SELECT hash FROM audit_events WHERE tenant_id = ? AND sequence = ?', [$chain, $sequence]);

        return \is_string($hash) ? $hash : null;
    }

    private static function int(mixed $value): int
    {
        return is_numeric($value) ? (int) $value : -1;
    }

    private static function string(mixed $value): string
    {
        return \is_string($value) ? $value : '';
    }

    private static function nullableString(mixed $value): ?string
    {
        return \is_string($value) ? $value : null;
    }
}
