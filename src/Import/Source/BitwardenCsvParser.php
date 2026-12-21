<?php

declare(strict_types=1);

namespace Keystead\Import\Source;

/**
 * Bitwarden CSV exports: folder (or collections, in organisation exports),
 * favorite, type, name, notes, fields, reprompt, login_uri,
 * login_username, login_password, login_totp.
 *
 * Custom fields come as "name: value" lines, several URIs separated by
 * commas. Only logins and notes exist in this format.
 */
final class BitwardenCsvParser implements Parser
{
    public function parse(#[\SensitiveParameter] string $content): ParsedFile
    {
        $rows = Csv::rows($content);
        $names = [] === $rows ? [] : array_keys($rows[0]);
        if (!\in_array('name', $names, true) || !\in_array('type', $names, true) || !Csv::has($names, ['folder', 'collections'])) {
            throw new UnreadableFile(UnreadableFile::COLUMNS);
        }

        $entries = [];
        foreach ($rows as $index => $row) {
            $type = strtolower(trim($row['type'] ?? ''));
            if ('login' !== $type && 'note' !== $type) {
                throw new UnreadableFile(UnreadableFile::WRONG_FORMAT, $index + 2);
            }
            $fields = [];
            $lines = preg_split('/\r\n|\n|\r/', $row['fields'] ?? '');
            foreach (false === $lines ? [] : $lines as $line) {
                if ('' === trim($line)) {
                    continue;
                }
                $parts = explode(': ', $line, 2);
                $fields[] = 2 === \count($parts) ? ['name' => $parts[0], 'value' => $parts[1]] : ['name' => '', 'value' => $line];
            }
            $folder = Csv::value($row, ['folder']);
            if ('' === trim($folder)) {
                // Organisation exports: the first collection.
                $folder = explode(',', Csv::value($row, ['collections']))[0];
            }

            $entries[] = new RawEntry(
                'note' === $type,
                Paths::split($folder, '/'),
                $row['name'] ?? '',
                $row['login_username'] ?? '',
                Paths::split($row['login_uri'] ?? '', ','),
                $row['login_password'] ?? '',
                $row['notes'] ?? '',
                $row['login_totp'] ?? '',
                [],
                array_values(array_filter($fields, static fn (array $field): bool => '' !== $field['value'])),
            );
        }

        return new ParsedFile($entries);
    }
}
