<?php

declare(strict_types=1);

namespace Keystead\Directory;

use Keystead\Identity\Directory\DirectoryAssignment;

/**
 * What the directory says about one person, and what they would get in
 * Keystead.
 */
final readonly class UserPreview
{
    /**
     * @param list<string> $mappedGroups names of the person's mapped directory groups
     */
    public function __construct(
        public DirectoryUser $user,
        public int $groupCount,
        public array $mappedGroups,
        public DirectoryAssignment $assignment,
        /** null: not checked */
        public ?bool $passwordAccepted,
    ) {
    }
}
