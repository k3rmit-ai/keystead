<?php

declare(strict_types=1);

namespace Keystead\Update\Install;

use Keystead\Update\Archive\ArchivePathPolicy;
use Keystead\Update\Archive\TarEntry;
use Keystead\Update\Archive\TarEntryType;
use Keystead\Update\Archive\TarGzReader;
use Keystead\Update\Archive\UnsafeArchive;
use Keystead\Update\UpdateFailed;
use Keystead\Update\Version;
use Symfony\Component\Filesystem\Filesystem;

/**
 * Extracts a verified package into releases/<version>.
 *
 * Extraction goes to a staging directory that is renamed into place only
 * when complete. The same reader and path policy as the inspection are
 * used, files are created exclusively (never through an existing path),
 * and permissions are normalized to 0644/0755.
 */
final readonly class ReleaseInstaller
{
    private const int CHUNK = 65_536;

    public function __construct(private TarGzReader $reader)
    {
    }

    public function install(string $packagePath, Version $version, InstallLayout $layout): string
    {
        $target = $layout->releasePath($version);
        if (file_exists($target) || is_link($target)) {
            throw UpdateFailed::at('extract', \sprintf('Release directory %s already exists.', $target));
        }

        $staging = $target.'.staging-'.bin2hex(random_bytes(4));
        $filesystem = new Filesystem();
        $filesystem->mkdir($staging, 0o755);
        $root = 'keystead-'.$version->toString();

        try {
            $this->reader->walk($packagePath, static function (TarEntry $entry, \Closure $read) use ($root, $staging): void {
                $relative = ArchivePathPolicy::normalize($entry->path, $root);
                if ('' === $relative) {
                    return;
                }
                $destination = $staging.'/'.$relative;

                if (TarEntryType::Directory === $entry->type) {
                    if (!is_dir($destination) && !mkdir($destination, 0o755, true) && !is_dir($destination)) {
                        throw UnsafeArchive::because('cannot create directory');
                    }
                    chmod($destination, 0o755);

                    return;
                }

                $parent = \dirname($destination);
                if (!is_dir($parent) && !mkdir($parent, 0o755, true) && !is_dir($parent)) {
                    throw UnsafeArchive::because('cannot create directory');
                }
                $handle = @fopen($destination, 'x');
                if (false === $handle) {
                    throw UnsafeArchive::because('cannot create file (duplicate entry?)');
                }
                try {
                    while (false !== ($chunk = $read(self::CHUNK))) {
                        if (false === fwrite($handle, $chunk)) {
                            throw UnsafeArchive::because('cannot write file');
                        }
                    }
                } finally {
                    fclose($handle);
                }
                chmod($destination, 0 !== ($entry->mode & 0o111) ? 0o755 : 0o644);
            });

            if (!rename($staging, $target)) {
                throw UpdateFailed::at('extract', 'Cannot move the extracted release into place.');
            }
        } catch (\Throwable $e) {
            $filesystem->remove($staging);
            throw $e;
        }

        return $target;
    }

    /**
     * Removes group and world write permission from every file and directory
     * of a release without following symlinks (the links into shared/ stay
     * untouched). Run after the release prepared itself: the deploy user
     * works with umask 0002 for shared data, but the web user (same group)
     * must never be able to change code, including the compiled cache.
     */
    public function seal(string $releaseDir): void
    {
        $iterator = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($releaseDir, \FilesystemIterator::SKIP_DOTS),
            \RecursiveIteratorIterator::SELF_FIRST,
        );

        foreach ([new \SplFileInfo($releaseDir), ...$iterator] as $item) {
            if (!$item instanceof \SplFileInfo || $item->isLink()) {
                continue;
            }
            $mode = $item->getPerms() & 0o7777;
            if (0 !== ($mode & 0o022) && !chmod($item->getPathname(), $mode & ~0o022)) {
                throw UpdateFailed::at('seal', \sprintf('Cannot remove write permission from %s.', $item->getPathname()));
            }
        }
    }
}
