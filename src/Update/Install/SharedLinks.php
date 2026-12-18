<?php

declare(strict_types=1);

namespace Keystead\Update\Install;

use Keystead\Update\UpdateFailed;

/**
 * Links per-installation data from shared/ into a release. Releases never
 * contain these paths themselves; a package that does is rejected.
 */
final class SharedLinks
{
    /** path inside the release => path inside shared/ */
    public const array LINKS = [
        '.env.local' => 'config/.env.local',
        'var/log' => 'var/log',
        'var/share' => 'var/share',
    ];

    public function apply(string $releaseDir, string $sharedDir): void
    {
        foreach (self::LINKS as $inRelease => $inShared) {
            $link = $releaseDir.'/'.$inRelease;
            if (file_exists($link) || is_link($link)) {
                throw UpdateFailed::at('link', \sprintf('Release must not contain "%s".', $inRelease));
            }
            $parent = \dirname($link);
            if (!is_dir($parent) && !mkdir($parent, 0o755, true) && !is_dir($parent)) {
                throw UpdateFailed::at('link', \sprintf('Cannot create "%s".', \dirname($inRelease)));
            }
            if (!symlink($sharedDir.'/'.$inShared, $link)) {
                throw UpdateFailed::at('link', \sprintf('Cannot link "%s".', $inRelease));
            }
        }
    }
}
