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
     * @return list<string> removed versions
     */
    public function prune(InstallLayout $layout, int $keep, array $protectedPaths): array
    {
        $releases = $layout->installedReleases();
        $removable = \array_slice($releases, 0, max(0, \count($releases) - $keep));
        $removed = [];
        $filesystem = new Filesystem();

        foreach ($removable as $version) {
            $path = $layout->releasePath($version);
            if (\in_array($path, $protectedPaths, true)) {
                continue;
            }
            $filesystem->remove($path);
            $removed[] = $version->toString();
        }

        return $removed;
    }
}
