<?php

declare(strict_types=1);

namespace Keystead\Import\Source;

/**
 * CSV exports of KeePass 2 ("Account", "Login Name", "Password", "Web Site",
 * "Comments") and of KeePassXC ("Group", "Title", "Username", "Password",
 * "URL", "Notes", "TOTP", ...). Columns are matched by name; unknown
 * columns become custom fields, bookkeeping columns are left out.
 *
 * KeePassXC writes the full group path including the root group
 * ("Root/Internet"); a first segment shared by every row is dropped.
 */
final class KeePassCsvParser implements Parser
{
    private const array GROUP = ['group'];
    private const array TITLE = ['title', 'account'];
    private const array USERNAME = ['username', 'user name', 'login name'];
    private const array PASSWORD = ['password'];
    private const array URL = ['url', 'web site'];
    private const array NOTES = ['notes', 'comments'];
    private const array TOTP = ['totp', 'otp'];
    private const array TAGS = ['tags'];
    private const array IGNORED = ['icon', 'last modified', 'created', 'expires', 'expiry time', 'uuid'];

    public function parse(#[\SensitiveParameter] string $content): ParsedFile
    {
        $rows = Csv::rows($content);
        $names = [] === $rows ? [] : array_keys($rows[0]);
        if (!Csv::has($names, self::PASSWORD) || !Csv::has($names, self::TITLE)) {
            throw new UnreadableFile(UnreadableFile::COLUMNS);
        }
        $known = [...self::GROUP, ...self::TITLE, ...self::USERNAME, ...self::PASSWORD, ...self::URL, ...self::NOTES, ...self::TOTP, ...self::TAGS, ...self::IGNORED];

        $paths = array_map(static fn (array $row): array => Paths::split(Csv::value($row, self::GROUP), '/'), $rows);
        $paths = Paths::dropSharedRoot($paths);

        $entries = [];
        foreach ($rows as $index => $row) {
            $fields = [];
            foreach ($row as $name => $value) {
                if (!\in_array($name, $known, true) && '' !== $value) {
                    $fields[] = ['name' => $name, 'value' => $value];
                }
            }
            $url = trim(Csv::value($row, self::URL));
            $entries[] = new RawEntry(
                false,
                $paths[$index] ?? [],
                Csv::value($row, self::TITLE),
                Csv::value($row, self::USERNAME),
                '' === $url ? [] : [$url],
                Csv::value($row, self::PASSWORD),
                Csv::value($row, self::NOTES),
                Csv::value($row, self::TOTP),
                Paths::tags(Csv::value($row, self::TAGS)),
                $fields,
            );
        }

        return new ParsedFile($entries);
    }
}
