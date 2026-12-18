<?php

declare(strict_types=1);

namespace Keystead\Update\Install;

use Keystead\Update\Version;

/**
 * Directory layout of a VM installation (see ADR 0006):
 *
 *   <base>/releases/<version>/   immutable releases, read-only for the web user
 *   <base>/shared/               configuration, logs, runtime data, update state
 *   <base>/current               symlink to the active release
 */
final readonly class InstallLayout
{
    public function __construct(public string $baseDir)
    {
    }

    /**
     * Detects the layout from the project directory of the running release
     * (`<base>/releases/<version>`), unless a base directory is configured.
     */
    public static function detect(string $projectDir, ?string $configuredBaseDir): ?self
    {
        if (null !== $configuredBaseDir && '' !== $configuredBaseDir) {
            return new self(rtrim($configuredBaseDir, '/'));
        }

        $real = realpath($projectDir);
        if (false === $real) {
            return null;
        }
        $parent = \dirname($real);

        return 'releases' === basename($parent) ? new self(\dirname($parent)) : null;
    }

    public function releasesDir(): string
    {
        return $this->baseDir.'/releases';
    }

    public function sharedDir(): string
    {
        return $this->baseDir.'/shared';
    }

    public function currentLink(): string
    {
        return $this->baseDir.'/current';
    }

    public function updateDir(): string
    {
        return $this->sharedDir().'/update';
    }

    public function downloadsDir(): string
    {
        return $this->updateDir().'/downloads';
    }

    public function backupsDir(): string
    {
        return $this->updateDir().'/backups';
    }

    public function stateFile(): string
    {
        return $this->updateDir().'/state.json';
    }

    public function lockFile(): string
    {
        return $this->updateDir().'/update.lock';
    }

    public function cacheFile(): string
    {
        return $this->updateDir().'/github-cache.json';
    }

    public function maintenanceFlag(): string
    {
        return $this->sharedDir().'/var/share/maintenance.flag';
    }

    public function releasePath(Version $version): string
    {
        return $this->releasesDir().'/'.$version->toString();
    }

    /**
     * Absolute path of the active release, or null if `current` is missing
     * or does not point to a directory directly below releases/.
     */
    public function currentReleasePath(): ?string
    {
        $target = is_link($this->currentLink()) ? readlink($this->currentLink()) : false;
        if (false === $target) {
            return null;
        }
        if (!str_starts_with($target, '/')) {
            $target = $this->baseDir.'/'.$target;
        }
        $target = rtrim($target, '/');

        return \dirname($target) === $this->releasesDir() && is_dir($target) ? $target : null;
    }

    public function currentVersion(): ?Version
    {
        $path = $this->currentReleasePath();
        if (null === $path) {
            return null;
        }

        try {
            return Version::fromString(basename($path));
        } catch (\InvalidArgumentException) {
            return null;
        }
    }

    /**
     * @return list<Version> installed release directories, oldest first
     */
    public function installedReleases(): array
    {
        $entries = is_dir($this->releasesDir()) ? scandir($this->releasesDir()) : false;
        $versions = [];
        foreach (false === $entries ? [] : $entries as $entry) {
            if (!is_dir($this->releasesDir().'/'.$entry)) {
                continue;
            }
            try {
                $versions[] = Version::fromString($entry);
            } catch (\InvalidArgumentException) {
                continue;
            }
        }
        usort($versions, static fn (Version $a, Version $b): int => $a->compare($b));

        return $versions;
    }
}
