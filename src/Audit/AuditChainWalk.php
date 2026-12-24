<?php

declare(strict_types=1);

namespace Keystead\Audit;

/**
 * Checks the events of one chain in sequence order, one stored row at a
 * time: sequence numbers from 1 without gaps, each event linked to its
 * predecessor's hash, each stored hash matching its fields, and at the end
 * the head row matching the last event. Used for the chains in the
 * database (AuditChainVerifier) and in tenant backups.
 */
final class AuditChainWalk
{
    private string $previous;
    private int $expected = 1;
    private ?ChainVerification $failure = null;

    public function __construct(private readonly string $chain)
    {
        $this->previous = AuditRecord::genesis($chain);
    }

    /**
     * @param array<string, mixed> $row an audit_events / platform_audit_events row
     *
     * @return bool false once the chain is broken; finish() says where
     */
    public function accept(array $row): bool
    {
        if (null !== $this->failure) {
            return false;
        }
        $sequence = self::int($row['sequence'] ?? null);
        if ($sequence !== $this->expected) {
            return $this->fail(\sprintf('Event %d is missing.', $this->expected), $this->expected);
        }
        $record = new AuditRecord(
            chain: $this->chain,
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
            return $this->fail(\sprintf('Event %d was modified (invalid text).', $sequence), $sequence);
        }
        if (!hash_equals($this->previous, $record->previousHash)) {
            return $this->fail(\sprintf('Event %d does not link to event %d.', $sequence, $sequence - 1), $sequence);
        }
        $hash = self::string($row['hash'] ?? null);
        if (!hash_equals($computed, $hash)) {
            return $this->fail(\sprintf('Event %d was modified.', $sequence), $sequence);
        }
        $this->previous = $hash;
        ++$this->expected;

        return true;
    }

    public function expected(): int
    {
        return $this->expected;
    }

    /**
     * @param array<string, mixed>|null $head the audit_chain_heads row, null if there is none
     */
    public function finish(?array $head): ChainVerification
    {
        if (null !== $this->failure) {
            return $this->failure;
        }
        $events = $this->expected - 1;
        if (null === $head) {
            return 0 === $events
                ? new ChainVerification($this->chain, 0, $this->previous)
                : new ChainVerification($this->chain, $events, $this->previous, 'The chain head is missing.');
        }
        if (self::int($head['last_sequence'] ?? null) !== $events || !hash_equals($this->previous, self::string($head['last_hash'] ?? null))) {
            return new ChainVerification($this->chain, $events, $this->previous, \sprintf('The chain head (event %s) does not match the last event (%d); events were removed from the end.', (string) self::int($head['last_sequence'] ?? null), $events), $events + 1);
        }

        return new ChainVerification($this->chain, $events, $this->previous);
    }

    private function fail(string $problem, int $at): bool
    {
        $this->failure = new ChainVerification($this->chain, $at - 1, $this->previous, $problem, $at);

        return false;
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
