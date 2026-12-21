<?php

declare(strict_types=1);

namespace Keystead\Import;

use Keystead\Vault\Domain\ImportedItem;

/**
 * The outcome of planning an import: every entry with its warnings or
 * error. Imports run all or nothing, so one error blocks the whole plan.
 */
final readonly class ImportPlan
{
    /**
     * @param list<PlannedEntry> $entries
     * @param array<string, int> $skipped
     */
    public function __construct(
        public array $entries,
        public array $skipped,
        public int $folders,
    ) {
    }

    public function hasErrors(): bool
    {
        return [] !== $this->errors();
    }

    /**
     * @return list<PlannedEntry>
     */
    public function errors(): array
    {
        return array_values(array_filter($this->entries, static fn (PlannedEntry $entry): bool => null !== $entry->error));
    }

    public function warningCount(): int
    {
        return array_sum(array_map(static fn (PlannedEntry $entry): int => \count($entry->warnings), $this->entries));
    }

    /**
     * @return list<ImportedItem>
     */
    public function items(): array
    {
        if ($this->hasErrors()) {
            throw new \LogicException('A plan with errors cannot be imported.');
        }

        return array_map(static fn (PlannedEntry $entry): ImportedItem => $entry->item ?? throw new \LogicException('Entry without item.'), $this->entries);
    }
}
