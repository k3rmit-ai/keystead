<?php

declare(strict_types=1);

namespace Keystead\Import;

/**
 * Parse an uploaded import in the worker (ADR 0045). Carries the job's key,
 * so the worker can read the upload; the message is removed once handled.
 */
final readonly class ParseImport
{
    public function __construct(
        public string $jobId,
        #[\SensitiveParameter]
        public string $key,
    ) {
    }
}
