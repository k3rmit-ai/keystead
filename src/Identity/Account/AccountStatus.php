<?php

declare(strict_types=1);

namespace Keystead\Identity\Account;

enum AccountStatus: string
{
    case Active = 'active';
    case Disabled = 'disabled';
}
