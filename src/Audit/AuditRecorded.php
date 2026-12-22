<?php

declare(strict_types=1);

namespace Keystead\Audit;

/**
 * Dispatched after an event was appended to a chain, still inside the
 * caller's transaction: listeners (security notifications, ADR 0033) act
 * exactly when the audited change commits.
 */
final readonly class AuditRecorded
{
    /**
     * @param string|null                $tenantId null for the platform chain
     * @param array<string, scalar|null> $context
     */
    public function __construct(
        public AuditRecord $record,
        public ?string $tenantId,
        public array $context,
    ) {
    }
}
