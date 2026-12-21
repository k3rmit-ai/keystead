<?php

declare(strict_types=1);

namespace Keystead\Identity\Directory;

/**
 * A person as the tenant's directory knows them after a successful
 * directory sign-in: the stable id (objectGUID, entryUUID), the sign-in
 * name, what Keystead shows and what the directory groups give.
 */
final readonly class DirectoryIdentity
{
    public function __construct(
        public string $externalId,
        public string $username,
        public string $displayName,
        public ?string $email,
        /** null: the groups could not be read; role and groups stay as they are. */
        public ?DirectoryAssignment $assignment = null,
    ) {
        if ('' === $externalId || \strlen($externalId) > 64) {
            throw new \InvalidArgumentException('A directory id has 1 to 64 characters.');
        }
    }
}
