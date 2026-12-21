<?php

declare(strict_types=1);

namespace Keystead\Directory;

/**
 * The members of one directory group: user ids (Active Directory) or keys
 * into the user index (normalised DNs, lower-case login names).
 */
final readonly class MembersOf
{
    /**
     * @param list<string> $ids  stable user ids
     * @param list<string> $keys normalised DNs or lower-case login names
     */
    public function __construct(
        public array $ids,
        public array $keys,
    ) {
    }
}
