<?php

declare(strict_types=1);

namespace Keystead\Vault\Browse;

/**
 * One folder in the vault sidebar tree: only folders the user may see
 * (readable, or leading to something readable).
 */
final readonly class FolderNode
{
    /**
     * @param list<FolderNode> $children  visible subfolders, by name
     * @param bool             $truncated subfolders exist but were left out (node limit)
     */
    public function __construct(
        public string $id,
        public string $name,
        public bool $personalRoot,
        public array $children,
        public bool $truncated = false,
    ) {
    }
}
