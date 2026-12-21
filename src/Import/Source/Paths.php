<?php

declare(strict_types=1);

namespace Keystead\Import\Source;

/**
 * @internal folder paths and tag lists as the export formats write them
 */
final class Paths
{
    /**
     * @param non-empty-string $separator
     *
     * @return list<string>
     */
    public static function split(string $path, string $separator): array
    {
        return array_values(array_filter(array_map('trim', explode($separator, $path)), static fn (string $name): bool => '' !== $name));
    }

    /**
     * Drops a first segment that every non-empty path shares (a root group
     * written into each path).
     *
     * @param array<int, list<string>> $paths
     *
     * @return array<int, list<string>>
     */
    public static function dropSharedRoot(array $paths): array
    {
        $first = null;
        foreach ($paths as $path) {
            if ([] === $path) {
                continue;
            }
            $first ??= $path[0];
            if ($path[0] !== $first) {
                return $paths;
            }
        }
        if (null === $first) {
            return $paths;
        }

        return array_map(static fn (array $path): array => \array_slice($path, 1), $paths);
    }

    /**
     * Tags separated by commas or semicolons.
     *
     * @return list<string>
     */
    public static function tags(string $tags): array
    {
        return self::split(str_replace(';', ',', $tags), ',');
    }
}
