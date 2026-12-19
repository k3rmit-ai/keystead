<?php

declare(strict_types=1);

namespace Keystead\Update\Install;

use Symfony\Component\Filesystem\Filesystem;

/**
 * Removes old releases, keeping the newest N and every protected path.
 */
final class ReleasePruner
{
    /**
     * @param list<string> $protectedPaths
     *
     * @return list<string> names of the removed release directories
     */
    public function prune(InstallLayout $layout, int $keep, array $protectedPaths): array
    {
        $releases = $layout->installedReleases();
        $removable = \array_slice($releases, 0, max(0, \count($releases) - $keep));
        $removed = [];
        $filesystem = new Filesystem();

        foreach ($removable as $release) {
            if (\in_array($release['path'], $protectedPaths, true)) {
                continue;
            }
            $filesystem->remove($release['path']);
            $removed[] = basename($release['path']);
        }

        return $removed;
    }
}
