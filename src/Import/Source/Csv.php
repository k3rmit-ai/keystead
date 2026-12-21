<?php

declare(strict_types=1);

namespace Keystead\Import\Source;

/**
 * @internal RFC 4180 reading for the CSV parsers: a header row, quoted
 *           fields with embedded line breaks, comma, semicolon or tab as
 *           separator (whichever the header uses most)
 */
final class Csv
{
    /**
     * @return list<array<string, string>> rows keyed by lower-cased, trimmed header names
     *
     * @throws UnreadableFile
     */
    public static function rows(#[\SensitiveParameter] string $content): array
    {
        $firstLine = strtok($content, "\r\n");
        $firstLine = false === $firstLine ? '' : $firstLine;
        $separator = ',';
        foreach ([';', "\t"] as $candidate) {
            if (substr_count($firstLine, $candidate) > substr_count($firstLine, $separator)) {
                $separator = $candidate;
            }
        }

        $stream = fopen('php://memory', 'w+');
        if (false === $stream) {
            throw new \RuntimeException('Cannot open a memory stream.');
        }
        try {
            fwrite($stream, $content);
            rewind($stream);
            $header = fgetcsv($stream, null, $separator, '"', '');
            if (!\is_array($header) || [null] === $header) {
                throw new UnreadableFile(UnreadableFile::COLUMNS);
            }
            $names = array_map(static fn (?string $name): string => strtolower(trim((string) $name)), $header);
            if (\count(array_unique($names)) !== \count($names)) {
                throw new UnreadableFile(UnreadableFile::COLUMNS);
            }
            $rows = [];
            $line = 1;
            while (false !== ($row = fgetcsv($stream, null, $separator, '"', ''))) {
                ++$line;
                if ([null] === $row) {
                    continue;
                }
                // Trailing empty cells (a trailing separator) are tolerated.
                while (\count($row) > \count($names) && '' === (string) end($row)) {
                    array_pop($row);
                }
                if (\count($row) > \count($names)) {
                    throw new UnreadableFile(UnreadableFile::MALFORMED, $line);
                }
                $row = array_pad(array_map(static fn (?string $cell): string => (string) $cell, $row), \count($names), '');
                $rows[] = array_combine($names, $row);
                if (\count($rows) > ParsedFile::MAX_ENTRIES) {
                    throw new UnreadableFile(UnreadableFile::TOO_MANY);
                }
            }

            return $rows;
        } finally {
            fclose($stream);
        }
    }

    /**
     * The first column of $row that one of $aliases names, or ''.
     *
     * @param array<string, string> $row
     * @param list<string>          $aliases lower-case
     */
    public static function value(array $row, array $aliases): string
    {
        foreach ($aliases as $alias) {
            if (isset($row[$alias])) {
                return $row[$alias];
            }
        }

        return '';
    }

    /**
     * @param list<string> $names   lower-case header names
     * @param list<string> $aliases
     */
    public static function has(array $names, array $aliases): bool
    {
        return [] !== array_intersect($names, $aliases);
    }
}
