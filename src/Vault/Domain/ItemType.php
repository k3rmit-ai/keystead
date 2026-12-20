<?php

declare(strict_types=1);

namespace Keystead\Vault\Domain;

enum ItemType: string
{
    /** Credentials: user name, URL, password, optional notes and custom secret fields. */
    case Login = 'login';

    /** A secure note. */
    case Note = 'note';
}
