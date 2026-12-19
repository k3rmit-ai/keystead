<?php

declare(strict_types=1);

namespace Keystead\Audit;

/**
 * One stored audit event, as the chain hash sees it. All fields are the
 * exact stored values, so verification recomputes the hash from the rows.
 */
final readonly class AuditRecord
{
    public const int FORMAT = 1;

    public function __construct(
        public string $chain,
        public int $sequence,
        public string $previousHash,
        public string $occurredAt,
        public string $actorType,
        public ?string $actorId,
        public string $actorLabel,
        public string $action,
        public ?string $subjectType,
        public ?string $subjectId,
        public ?string $ip,
        public string $context,
    ) {
    }

    /**
     * SHA-256 over a canonical JSON array of all fields (fixed order). Any
     * change to a field, the order, the chain or the predecessor changes it.
     */
    public function hash(): string
    {
        return hash('sha256', json_encode([
            self::FORMAT,
            $this->chain,
            $this->sequence,
            $this->previousHash,
            $this->occurredAt,
            $this->actorType,
            $this->actorId,
            $this->actorLabel,
            $this->action,
            $this->subjectType,
            $this->subjectId,
            $this->ip,
            $this->context,
        ], \JSON_UNESCAPED_SLASHES | \JSON_UNESCAPED_UNICODE | \JSON_THROW_ON_ERROR));
    }

    /**
     * The "previous hash" of a chain's first event; binds it to the chain.
     */
    public static function genesis(string $chain): string
    {
        return hash('sha256', 'keystead-audit-genesis-v1:'.$chain);
    }
}
