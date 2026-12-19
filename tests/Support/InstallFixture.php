<?php

declare(strict_types=1);

namespace Keystead\Tests\Support;

use Symfony\Component\Filesystem\Filesystem;

/**
 * A temporary installation layout:
 *   base/releases/<version>/   installed releases
 *   base/shared/               config, var/log, var/share, update state
 *   base/current -> releases/<version>
 */
final class InstallFixture
{
    public readonly string $base;

    public function __construct(string $installedVersion = '0.2.0')
    {
        $this->base = sys_get_temp_dir().'/keystead-install-'.bin2hex(random_bytes(6));
        mkdir($this->base.'/releases/'.$installedVersion.'/bin', 0o755, true);
        file_put_contents($this->base.'/releases/'.$installedVersion.'/VERSION', $installedVersion."\n");
        mkdir($this->base.'/shared/config', 0o755, true);
        mkdir($this->base.'/shared/var/log', 0o755, true);
        mkdir($this->base.'/shared/var/share', 0o755, true);
        file_put_contents($this->base.'/shared/config/.env.local', "APP_SECRET=test\n");
        symlink($this->base.'/releases/'.$installedVersion, $this->base.'/current');
    }

    public function addRelease(string $version): void
    {
        mkdir($this->base.'/releases/'.$version, 0o755, true);
        file_put_contents($this->base.'/releases/'.$version.'/VERSION', $version."\n");
    }

    public function currentTarget(): string
    {
        return (string) readlink($this->base.'/current');
    }

    /** Version of the active release, ignoring the "+<timestamp>" directory suffix. */
    public function currentVersion(): string
    {
        return self::versionOf(basename($this->currentTarget()));
    }

    /**
     * @return list<string> versions of all release directories, sorted
     */
    public function releaseVersions(): array
    {
        return array_map(self::versionOf(...), $this->releaseDirectories());
    }

    private static function versionOf(string $directory): string
    {
        return explode('+', $directory, 2)[0];
    }

    /**
     * @return list<string>
     */
    public function releaseDirectories(): array
    {
        $entries = scandir($this->base.'/releases');
        $dirs = array_values(array_filter(false === $entries ? [] : $entries, static fn (string $e): bool => '.' !== $e[0]));
        sort($dirs);

        return $dirs;
    }

    public function remove(): void
    {
        new Filesystem()->remove($this->base);
    }
}
