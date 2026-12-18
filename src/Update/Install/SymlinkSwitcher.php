<?php

declare(strict_types=1);

namespace Keystead\Update\Install;

use Keystead\Update\UpdateFailed;

/**
 * Points `current` to another release atomically: a new symlink is created
 * next to it and renamed over the old one (rename(2) is atomic).
 */
final class SymlinkSwitcher
{
    public function switchTo(InstallLayout $layout, string $releasePath): void
    {
        if (\dirname($releasePath) !== $layout->releasesDir() || !is_dir($releasePath)) {
            throw UpdateFailed::at('switch', 'Target is not an installed release.');
        }

        $temporary = $layout->currentLink().'.'.bin2hex(random_bytes(4));
        if (!symlink($releasePath, $temporary)) {
            throw UpdateFailed::at('switch', 'Cannot create the new current symlink.');
        }
        if (!rename($temporary, $layout->currentLink())) {
            unlink($temporary);
            throw UpdateFailed::at('switch', 'Cannot replace the current symlink.');
        }
    }
}
