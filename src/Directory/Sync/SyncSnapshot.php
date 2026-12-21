<?php

declare(strict_types=1);

namespace Keystead\Directory\Sync;

use Keystead\Directory\DirectoryUser;
use Keystead\Directory\Domain\DirectoryGroup;
use Keystead\Directory\Domain\DirectoryGroupMapping;

/**
 * What a directory reported in one synchronisation, read completely before
 * anything changes.
 */
final readonly class SyncSnapshot
{
    /**
     * @param array<string, DirectoryUser>                       $users     by stable id
     * @param array<string, true>                                $ambiguous ids reported twice (left alone)
     * @param list<DirectoryGroupMapping>                        $mappings
     * @param array<string, list<string>>                        $memberOf  mapped directory group ids per user id
     * @param list<string>                                       $missing   mapped groups missing or empty
     * @param list<array{DirectoryGroupMapping, DirectoryGroup}> $followed  mapped groups as the directory reports them now
     */
    public function __construct(
        public array $users,
        public array $ambiguous,
        public array $mappings,
        public array $memberOf,
        public array $missing,
        public array $followed,
    ) {
    }
}
