<?php

declare(strict_types=1);

namespace Keystead\Import;

use Keystead\Vault\Domain\ImportedItem;

/**
 * One entry of the preview: what will be created (no secret values, only
 * the names of the secret fields), warnings about what was adjusted and,
 * when it cannot be imported, the error. Warnings and errors are
 * translation key suffixes (import.warning.*, import.error.*).
 */
final readonly class PlannedEntry
{
    /**
     * @param list<string> $path
     * @param list<string> $fieldNames
     * @param list<string> $warnings
     */
    public function __construct(
        public int $number,
        public array $path,
        public string $title,
        public string $username,
        public string $url,
        public bool $note,
        public array $fieldNames,
        public array $warnings,
        public ?string $error,
        public ?ImportedItem $item,
    ) {
    }
}
