<?php

declare(strict_types=1);

namespace Keystead\Vault\Browse;

use Keystead\Vault\Domain\Folder;

/**
 * The entry points of the vault for one user.
 */
final readonly class Roots
{
    /**
     * @param list<Folder> $shared visible top-level shared folders
     * @param list<Folder> $others personal roots of other users (administrator visibility)
     */
    public function __construct(
        public Folder $personal,
        public array $shared,
        public array $others,
    ) {
    }
}
