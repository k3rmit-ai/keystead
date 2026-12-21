<?php

declare(strict_types=1);

namespace Keystead\Vault\Domain;

use Keystead\Vault\Vault;

/**
 * One item of an import: where it goes (folder names below the import's
 * target folder, outermost first) and what it holds. Built and validated
 * by the Import module; Vault::import() creates them all or none.
 */
final readonly class ImportedItem
{
    /** @var list<string> */
    public array $path;

    /**
     * @param list<string> $path folder names below the target, outermost first
     */
    public function __construct(
        array $path,
        public ItemType $type,
        public ItemMetadata $metadata,
        public SecretFields $secrets,
    ) {
        if (\count($path) > Vault::MAX_DEPTH) {
            throw new \InvalidArgumentException(\sprintf('Folders nest at most %d levels deep.', Vault::MAX_DEPTH));
        }
        $clean = [];
        foreach ($path as $name) {
            $clean[] = Text::singleLine($name, Folder::MAX_NAME_LENGTH, 'A folder name');
        }
        $this->path = $clean;
    }
}
