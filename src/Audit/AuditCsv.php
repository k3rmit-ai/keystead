<?php

declare(strict_types=1);

namespace Keystead\Audit;

/**
 * Audit events as CSV (RFC 4180, UTF-8 with byte order mark so spreadsheet
 * programs detect the encoding). Cells that a spreadsheet would read as a
 * formula (=, +, -, @, | or %, also after leading whitespace or control
 * characters) get a leading apostrophe (OWASP CSV injection); spreadsheet
 * programs show it.
 */
final class AuditCsv
{
    public const array COLUMNS = ['sequence', 'occurred_at_utc', 'actor_type', 'actor', 'action', 'subject_type', 'subject_id', 'ip', 'details'];

    /**
     * @param resource $stream
     */
    public static function header($stream): void
    {
        fwrite($stream, "\xEF\xBB\xBF");
        self::row($stream, self::COLUMNS);
    }

    /**
     * @param resource $stream
     */
    public static function entry($stream, AuditEntry $entry): void
    {
        $details = [];
        foreach ($entry->context as $key => $value) {
            $details[] = $key.'='.match (true) {
                true === $value => 'true',
                false === $value => 'false',
                null === $value => '',
                default => (string) $value,
            };
        }
        self::row($stream, [
            (string) $entry->sequence,
            $entry->occurredAt->format('Y-m-d H:i:s'),
            $entry->actorType,
            $entry->actorLabel,
            $entry->action,
            $entry->subjectType ?? '',
            $entry->subjectId ?? '',
            $entry->ip ?? '',
            implode('; ', $details),
        ]);
    }

    public static function cell(string $value): string
    {
        $start = ltrim($value, " \t\r\n\0\x0B\f");
        $risky = $start !== $value || \in_array(substr($start, 0, 1), ['=', '+', '-', '@', '|', '%'], true);

        return $risky ? "'".$value : $value;
    }

    /**
     * The last line: not an event, it says whether the file is complete.
     *
     * @param resource $stream
     */
    public static function trailer($stream, int $rows, string $state): void
    {
        self::row($stream, ['# end', 'rows='.$rows, 'state='.$state]);
    }

    /**
     * @param resource     $stream
     * @param list<string> $cells
     */
    private static function row($stream, array $cells): void
    {
        fputcsv($stream, array_map(self::cell(...), $cells), ',', '"', '', "\r\n");
    }
}
