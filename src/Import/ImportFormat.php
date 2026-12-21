<?php

declare(strict_types=1);

namespace Keystead\Import;

use Keystead\Import\Source\BitwardenCsvParser;
use Keystead\Import\Source\BitwardenJsonParser;
use Keystead\Import\Source\KeePassCsvParser;
use Keystead\Import\Source\KeePassXmlParser;
use Keystead\Import\Source\ParsedFile;
use Keystead\Import\Source\Parser;
use Keystead\Import\Source\UnreadableFile;

/**
 * The export formats Keystead reads (translation keys import.format.<value>).
 */
enum ImportFormat: string
{
    case KeePassXml = 'keepass_xml';
    case KeePassCsv = 'keepass_csv';
    case BitwardenJson = 'bitwarden_json';
    case BitwardenCsv = 'bitwarden_csv';

    /** Largest accepted file. */
    public const int MAX_BYTES = 5 * 1024 * 1024;

    public function parser(): Parser
    {
        return match ($this) {
            self::KeePassXml => new KeePassXmlParser(),
            self::KeePassCsv => new KeePassCsvParser(),
            self::BitwardenJson => new BitwardenJsonParser(),
            self::BitwardenCsv => new BitwardenCsvParser(),
        };
    }

    /**
     * Checks size and encoding, drops a byte order mark and parses.
     *
     * @throws UnreadableFile
     */
    public function read(#[\SensitiveParameter] string $content): ParsedFile
    {
        if (\strlen($content) > self::MAX_BYTES) {
            throw new UnreadableFile(UnreadableFile::TOO_LARGE);
        }
        if (str_starts_with($content, "\xEF\xBB\xBF")) {
            $content = substr($content, 3);
        }
        if ('' === trim($content)) {
            throw new UnreadableFile(UnreadableFile::EMPTY);
        }
        // NUL bytes: UTF-16 would pass as UTF-8 and slip past the XML checks.
        if (!mb_check_encoding($content, 'UTF-8') || str_contains($content, "\0")) {
            throw new UnreadableFile(UnreadableFile::NOT_UTF8);
        }

        return $this->parser()->parse($content);
    }
}
