<?php

declare(strict_types=1);

namespace Keystead\Vault\Domain;

enum ItemType: string
{
    /** Credentials: user name, URL, password, TOTP, notes. */
    case Login = 'login';

    /** A secure note. */
    case Note = 'note';

    // Templates (ADR 0031); the fields are defined in ItemTemplate.
    case Card = 'card';
    case Bank = 'bank';
    case SshKey = 'ssh_key';
    case ApiKey = 'api_key';
    case Server = 'server';
    case Database = 'database';
    case Wifi = 'wifi';
    case License = 'license';
    case Identity = 'identity';

    public function template(): ItemTemplate
    {
        return ItemTemplate::of($this);
    }
}
