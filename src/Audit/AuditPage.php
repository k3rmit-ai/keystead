<?php

declare(strict_types=1);

namespace Keystead\Audit;

/**
 * One page of audit events, newest first; $nextBefore is the sequence to
 * pass for the next (older) page, null on the last page.
 */
final readonly class AuditPage
{
    /**
     * @param list<AuditEntry> $entries
     */
    public function __construct(
        public array $entries,
        public ?int $nextBefore,
    ) {
    }
}
