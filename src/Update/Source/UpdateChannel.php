<?php

declare(strict_types=1);

namespace Keystead\Update\Source;

use Keystead\Update\Version;

enum UpdateChannel: string
{
    /** Stable releases only (default). */
    case Stable = 'stable';
    /** Stable, release candidates and betas. */
    case Beta = 'beta';
    /** Everything, including alpha releases (testing only). */
    case Alpha = 'alpha';

    public function accepts(Version $version): bool
    {
        return match ($this) {
            self::Stable => !$version->isPrerelease(),
            self::Beta => 'alpha' !== $version->channel(),
            self::Alpha => true,
        };
    }
}
