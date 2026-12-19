<?php

declare(strict_types=1);

namespace Keystead\Audit;

final readonly class ChainVerification
{
    public function __construct(
        public string $chain,
        public int $events,
        public string $headHash,
        public ?string $problem = null,
        public ?int $brokenAt = null,
    ) {
    }

    public function intact(): bool
    {
        return null === $this->problem;
    }
}
