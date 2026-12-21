<?php

declare(strict_types=1);

namespace Keystead\Import;

use Keystead\Import\Source\ParsedFile;
use Keystead\Import\Source\RawEntry;

/**
 * A parsed upload waiting for the user's confirmation, with the options it
 * was previewed with.
 */
final readonly class StagedImport
{
    public function __construct(
        public ImportFormat $format,
        public bool $keepFolders,
        public ParsedFile $file,
    ) {
    }

    public function toJson(): string
    {
        return json_encode([
            'format' => $this->format->value,
            'keep_folders' => $this->keepFolders,
            'skipped' => $this->file->skipped,
            'entries' => array_map(static fn (RawEntry $entry): array => $entry->toArray(), $this->file->entries),
        ], \JSON_THROW_ON_ERROR | \JSON_UNESCAPED_UNICODE | \JSON_UNESCAPED_SLASHES);
    }

    /**
     * @throws \UnexpectedValueException for anything toJson() did not write
     */
    public static function fromJson(#[\SensitiveParameter] string $json): self
    {
        try {
            $data = json_decode($json, true, 16, \JSON_THROW_ON_ERROR);
        } catch (\JsonException $e) {
            throw new \UnexpectedValueException('Malformed staged import.', 0, $e);
        }
        if (!\is_array($data) || !\is_string($data['format'] ?? null) || !\is_bool($data['keep_folders'] ?? null)
            || !\is_array($data['skipped'] ?? null) || !\is_array($data['entries'] ?? null)) {
            throw new \UnexpectedValueException('Malformed staged import.');
        }
        $format = ImportFormat::tryFrom($data['format']) ?? throw new \UnexpectedValueException('Malformed staged import.');
        $skipped = [];
        foreach ($data['skipped'] as $kind => $count) {
            if (!\is_string($kind) || !\is_int($count)) {
                throw new \UnexpectedValueException('Malformed staged import.');
            }
            $skipped[$kind] = $count;
        }
        $entries = [];
        foreach ($data['entries'] as $entry) {
            $entries[] = RawEntry::fromArray(\is_array($entry) ? $entry : throw new \UnexpectedValueException('Malformed staged import.'));
        }

        return new self($format, $data['keep_folders'], new ParsedFile($entries, $skipped));
    }
}
