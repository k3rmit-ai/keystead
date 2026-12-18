<?php

declare(strict_types=1);

namespace Keystead\Update\Archive;

/**
 * Checks a release archive before it is extracted: every entry must be a
 * file or directory below the expected root directory, without traversal,
 * links, special permission bits or duplicates, and within size limits.
 */
final readonly class ArchiveInspector
{
    public function __construct(
        private TarGzReader $reader,
        private ArchiveLimits $limits,
    ) {
    }

    public function inspect(string $path, string $root): ArchiveSummary
    {
        if (1 !== preg_match('/^[A-Za-z0-9][A-Za-z0-9._-]*$/D', $root)) {
            throw new \InvalidArgumentException('Invalid archive root name.');
        }

        $seen = [];
        $entries = 0;
        $files = 0;
        $directories = 0;
        $bytes = 0;

        $this->reader->walk($path, function (TarEntry $entry) use ($root, &$seen, &$entries, &$files, &$directories, &$bytes): void {
            if (++$entries > $this->limits->maxEntries) {
                throw UnsafeArchive::because('too many entries');
            }

            $relative = ArchivePathPolicy::normalize($entry->path, $root);
            if (1 === $entries && ('' !== $relative || TarEntryType::Directory !== $entry->type)) {
                throw UnsafeArchive::because('archive must start with the package root directory');
            }
            if (0 !== ($entry->mode & 0o7000)) {
                throw UnsafeArchive::because('unsafe file mode (setuid, setgid or sticky)');
            }
            if (isset($seen[$relative])) {
                throw UnsafeArchive::because('duplicate entry');
            }
            $seen[$relative] = true;

            if (TarEntryType::File === $entry->type) {
                ++$files;
                $bytes += $entry->size;
                if ($bytes > $this->limits->maxTotalBytes) {
                    throw UnsafeArchive::because('size limit exceeded');
                }
            } else {
                ++$directories;
            }
        });

        if (0 === $entries) {
            throw UnsafeArchive::because('empty archive');
        }

        return new ArchiveSummary($files, $directories, $bytes);
    }
}
