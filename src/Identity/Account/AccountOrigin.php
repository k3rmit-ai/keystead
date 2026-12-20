<?php

declare(strict_types=1);

namespace Keystead\Identity\Account;

/**
 * Where a tenant user's identity lives: a local account with its password
 * in Keystead, or an account of the tenant's directory.
 */
enum AccountOrigin: string
{
    case Local = 'local';
    case Directory = 'directory';
}
