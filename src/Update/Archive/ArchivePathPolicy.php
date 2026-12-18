<?php

declare(strict_types=1);

namespace Keystead\Update\Archive;

/**
 * Path rules for release archives. Used for inspection and for extraction,
 * so both always agree on what is allowed.
 */
final class ArchivePathPolicy
{
    private const int MAX_PATH_LENGTH = 4096;

    /**
     * @return string path relative to the package root ('' for the root itself)
     */
    public static function normalize(string $raw, string $root): string
    {
        if ('' === $raw) {
            throw UnsafeArchive::because('empty path');
        }
        if (1 === preg_match('/[\x00-\x1F\x7F]/', $raw)) {
            throw UnsafeArchive::because('control character in path');
        }
        if (str_contains($raw, '\\')) {
            throw UnsafeArchive::because('backslash in path');
        }
        if (str_starts_with($raw, '/')) {
            throw UnsafeArchive::because('absolute path');
        }
        if (\strlen($raw) > self::MAX_PATH_LENGTH) {
            throw UnsafeArchive::because('path too long');
        }

        $segments = [];
        foreach (explode('/', $raw) as $segment) {
            if ('' === $segment || '.' === $segment) {
                continue;
            }
            if ('..' === $segment) {
                throw UnsafeArchive::because('path traversal');
            }
            $segments[] = $segment;
        }

        if ([] === $segments || $segments[0] !== $root) {
            throw UnsafeArchive::because('entry outside the package root');
        }

        return implode('/', \array_slice($segments, 1));
    }
}
