<?php

declare(strict_types=1);

namespace Keystead\Import\Source;

/**
 * What a parser read from an export file: its entries and what it left out
 * on purpose (attachments, history, the recycle bin, ...), counted per kind
 * so the preview can say so.
 */
final readonly class ParsedFile
{
    /**
     * Entries per import; larger exports are split by the user. The import
     * runs in one transaction under the tenant's folder-tree lock (other
     * folder changes in the tenant wait), and 1000 entries take a few
     * seconds on modest hardware.
     */
    public const int MAX_ENTRIES = 1000;

    /** Kinds of skipped content (translation keys import.skipped.<kind>). */
    public const array SKIPPED_KINDS = ['attachments', 'history', 'recycle_bin', 'trash', 'passkeys', 'linked_fields'];

    /** @var array<string, int> */
    public array $skipped;

    /**
     * @param list<RawEntry>     $entries
     * @param array<string, int> $skipped kind => count, kinds from SKIPPED_KINDS
     *
     * @throws UnreadableFile without entries or with too many
     */
    public function __construct(
        public array $entries,
        array $skipped = [],
    ) {
        if ([] === $entries) {
            throw new UnreadableFile(UnreadableFile::EMPTY);
        }
        if (\count($entries) > self::MAX_ENTRIES) {
            throw new UnreadableFile(UnreadableFile::TOO_MANY);
        }
        $clean = [];
        foreach ($skipped as $kind => $count) {
            if (!\in_array($kind, self::SKIPPED_KINDS, true)) {
                throw new \InvalidArgumentException(\sprintf('Unknown skipped kind "%s".', $kind));
            }
            if ($count > 0) {
                $clean[$kind] = $count;
            }
        }
        ksort($clean);
        $this->skipped = $clean;
    }
}
