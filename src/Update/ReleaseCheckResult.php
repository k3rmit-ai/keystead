<?php

declare(strict_types=1);

namespace Keystead\Update;

/**
 * Outcome of ReleaseCheck: verified, or failed with a reason.
 */
final readonly class ReleaseCheckResult
{
    private function __construct(
        public bool $verified,
        public ?Version $version,
        public ?string $error,
    ) {
    }

    public static function verified(Version $version): self
    {
        return new self(true, $version, null);
    }

    public static function failed(string $error): self
    {
        return new self(false, null, $error);
    }
}
