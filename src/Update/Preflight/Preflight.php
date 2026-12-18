<?php

declare(strict_types=1);

namespace Keystead\Update\Preflight;

use Keystead\Update\Install\InstallLayout;
use Keystead\Update\Verification\ReleaseManifest;

/**
 * Checks before maintenance mode is enabled whether a release can be
 * installed here. Returns every problem found, not just the first.
 */
final readonly class Preflight
{
    public function __construct(private SystemProbe $probe)
    {
    }

    /**
     * @return list<string> problems; empty when the update may proceed
     */
    public function check(ReleaseManifest $manifest, InstallLayout $layout): array
    {
        $problems = [];

        if (version_compare($this->probe->phpVersion(), $manifest->phpMin, '<')) {
            $problems[] = \sprintf('PHP %s or newer is required (running %s).', $manifest->phpMin, $this->probe->phpVersion());
        }
        foreach ($manifest->extensions as $extension) {
            if (!$this->probe->extensionLoaded($extension)) {
                $problems[] = \sprintf('PHP extension "%s" is required.', $extension);
            }
        }
        foreach ($manifest->extensionsAnyOf as $group) {
            if ([] === array_filter($group, $this->probe->extensionLoaded(...))) {
                $problems[] = \sprintf('At least one of the extensions %s is required.', implode(', ', $group));
            }
        }

        $free = $this->probe->freeBytes($layout->releasesDir());
        if (null !== $free && $free < $manifest->diskBytes) {
            $problems[] = \sprintf('Not enough free disk space: %d bytes needed, %d available.', $manifest->diskBytes, $free);
        }

        foreach ([$layout->releasesDir(), $layout->baseDir, \dirname($layout->maintenanceFlag())] as $path) {
            if (!$this->probe->isWritable($path)) {
                $problems[] = \sprintf('%s is not writable for the update user.', $path);
            }
        }

        if (!is_link($layout->currentLink())) {
            $problems[] = \sprintf('%s must be a symbolic link.', $layout->currentLink());
        }
        if (!is_file($layout->sharedDir().'/config/.env.local')) {
            $problems[] = \sprintf('%s/config/.env.local is missing.', $layout->sharedDir());
        }

        return $problems;
    }
}
