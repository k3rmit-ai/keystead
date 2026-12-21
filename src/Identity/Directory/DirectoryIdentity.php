<?php

declare(strict_types=1);

namespace Keystead\Identity\Directory;

/**
 * A person as the tenant's directory knows them after a successful
 * directory sign-in: the stable id (objectGUID, entryUUID), the sign-in
 * name and what Keystead shows.
 */
final readonly class DirectoryIdentity
{
    public function __construct(
        public string $externalId,
        public string $username,
        public string $displayName,
        public ?string $email,
    ) {
        if ('' === $externalId || \strlen($externalId) > 64) {
            throw new \InvalidArgumentException('A directory id has 1 to 64 characters.');
        }
    }
}
