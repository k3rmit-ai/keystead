<?php

declare(strict_types=1);

namespace Keystead\Audit;

/**
 * One audit event as shown in the audit log pages and exports. The context
 * never holds secrets (AuditContext refuses them when writing).
 */
final readonly class AuditEntry
{
    /**
     * @param array<string, scalar|null> $context
     */
    public function __construct(
        public int $sequence,
        public \DateTimeImmutable $occurredAt,
        public string $actorType,
        public string $actorLabel,
        public string $action,
        public ?string $subjectType,
        public ?string $subjectId,
        public ?string $ip,
        public array $context,
    ) {
    }

    /**
     * @param array<string, mixed> $row
     */
    public static function fromRow(array $row): self
    {
        $string = static fn (string $key): string => \is_string($row[$key] ?? null) ? $row[$key] : '';
        $nullable = static fn (string $key): ?string => \is_string($row[$key] ?? null) ? $row[$key] : null;
        $sequence = $row['sequence'] ?? null;
        $context = [];
        try {
            $decoded = json_decode($string('context'), true, 8, \JSON_THROW_ON_ERROR);
            foreach (\is_array($decoded) ? $decoded : [] as $key => $value) {
                if (\is_string($key) && (null === $value || \is_scalar($value))) {
                    $context[$key] = $value;
                }
            }
        } catch (\JsonException) {
        }

        return new self(
            is_numeric($sequence) ? (int) $sequence : 0,
            new \DateTimeImmutable($string('occurred_at'), new \DateTimeZone('UTC')),
            $string('actor_type'),
            $string('actor_label'),
            $string('action'),
            $nullable('subject_type'),
            $nullable('subject_id'),
            $nullable('ip'),
            $context,
        );
    }
}
