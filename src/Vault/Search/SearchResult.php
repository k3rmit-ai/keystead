<?php

declare(strict_types=1);

namespace Keystead\Vault\Search;

use Keystead\Access\Permission;
use Keystead\Vault\Domain\Item;

final readonly class SearchResult
{
    /**
     * @param list<array{item: Item, permission: Permission}> $hits      at most VaultSearch::LIMIT
     * @param bool                                            $truncated there are more matches
     */
    public function __construct(
        public array $hits,
        public bool $truncated,
    ) {
    }
}
