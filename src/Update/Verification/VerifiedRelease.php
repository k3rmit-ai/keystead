<?php

declare(strict_types=1);

namespace Keystead\Update\Verification;

final readonly class VerifiedRelease
{
    public function __construct(
        public ReleaseManifest $manifest,
        public string $packagePath,
    ) {
    }
}
