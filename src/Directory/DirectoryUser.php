<?php

declare(strict_types=1);

namespace Keystead\Directory;

use Keystead\Identity\Directory\DirectoryIdentity;

/**
 * A user entry found in the directory, before the password is checked.
 */
final readonly class DirectoryUser
{
    public function __construct(
        public string $dn,
        public DirectoryIdentity $identity,
        public bool $usable,
        /** Active Directory: binary SID of the user's primary group (not listed in member/memberOf). */
        public ?string $primaryGroupSid = null,
    ) {
    }
}
