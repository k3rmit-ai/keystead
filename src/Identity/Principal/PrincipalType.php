<?php

declare(strict_types=1);

namespace Keystead\Identity\Principal;

/**
 * Who can receive rights and key shares.
 */
enum PrincipalType: string
{
    case User = 'user';
    case Group = 'group';
}
