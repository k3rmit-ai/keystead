<?php

declare(strict_types=1);

namespace Keystead\Update\Verification;

final readonly class ReleaseArtifact
{
    public function __construct(
        public string $name,
        public string $sha256,
        public ?int $size,
        public ?int $unpackedSize = null,
    ) {
    }
}
