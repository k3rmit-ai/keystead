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

    /**
     * A fresh directory for one installation attempt:
     * releases/<version>+<UTC timestamp>-<random>. A path is never used
     * twice, not even after a failed attempt was removed: PHP-FPM (OPcache
     * without timestamp checks) may still hold code compiled from that
     * attempt under its path.
     */
    public function newReleasePath(Version $version): string
    {
        do {
            $path = $this->releasesDir().'/'.$version->toString().'+'.gmdate('YmdHis').'-'.bin2hex(random_bytes(4));
        } while (file_exists($path) || is_link($path));

        return $path;
    }

    /**
     * Version of a release directory named "<version>" or
     * "<version>+<YYYYmmddHHMMSS>[-<hex>]"; null for anything else.
     */
    public static function versionOfDirectory(string $name): ?Version
    {
        if (1 !== preg_match('/^([^+]+)(?:\+\d{14}(?:-[0-9a-f]{1,16})?)?$/D', $name, $m)) {
            return null;
        }

        try {
            return Version::fromString($m[1]);
        } catch (\InvalidArgumentException) {
            return null;
        }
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

        return null === $path ? null : self::versionOfDirectory(basename($path));
    }

    /**
     * @return list<array{version: Version, path: string}> installed releases, oldest first
     */
    public function installedReleases(): array
    {
        $entries = is_dir($this->releasesDir()) ? scandir($this->releasesDir()) : false;
        $releases = [];
        foreach (false === $entries ? [] : $entries as $entry) {
            $version = self::versionOfDirectory($entry);
            $path = $this->releasesDir().'/'.$entry;
            if (null !== $version && is_dir($path) && !is_link($path)) {
                $releases[] = ['version' => $version, 'path' => $path];
            }
        }
        usort($releases, static fn (array $a, array $b): int => [$a['version']->compare($b['version']), $a['path']] <=> [0, $b['path']]);

        return $releases;
    }
}
