<?php

declare(strict_types=1);

namespace Keystead\Vault\Browse;

use Keystead\Vault\Domain\Folder;
use Keystead\Vault\Domain\Item;

/**
 * What the vault sidebar shows: recently used items, the personal folder
 * tree, the shared folder trees and, for administrators with visibility,
 * the personal roots of others.
 */
final readonly class Sidebar
{
    /**
     * @param list<Item>          $favorites
     * @param list<Item>          $recent
     * @param list<FolderNode>    $shared
     * @param list<Folder>        $others
     * @param array<string, true> $openIds   the folders on the path to the current one, the current one included
     */
    public function __construct(
        public array $favorites,
        public array $recent,
        public FolderNode $personal,
        public array $shared,
        public array $others,
        public array $openIds,
        public ?string $currentId,
        public bool $mayCreateTop,
    ) {
    }

    public function isOpen(string $folderId): bool
    {
        return isset($this->openIds[$folderId]);
    }
}
