<?php

declare(strict_types=1);

namespace Keystead\Directory\Domain;

use Keystead\Identity\Group\Group;

/**
 * A group as the directory reports it: stable id, DN and name.
 */
final readonly class DirectoryGroup
{
    public string $name;

    public function __construct(
        public string $id,
        public string $dn,
        string $name,
    ) {
        if ('' === $id || \strlen($id) > 64) {
            throw new \InvalidArgumentException('A directory id has 1 to 64 characters.');
        }
        if ('' === $dn || \strlen($dn) > DirectoryConnection::MAX_DN_LENGTH) {
            throw new \InvalidArgumentException('The DN of the group is too long.');
        }
        $name = trim((string) preg_replace('/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]+/u', ' ', mb_check_encoding($name, 'UTF-8') ? $name : ''));
        $this->name = '' === $name ? $id : mb_substr($name, 0, Group::MAX_NAME_LENGTH);
    }
}
