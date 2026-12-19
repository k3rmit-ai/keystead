<?php

declare(strict_types=1);

namespace Keystead\Tenancy\Key;

enum TenantKeyState: string
{
    /** Encrypts new data. Exactly one per tenant. */
    case Active = 'active';

    /** Replaced by a newer key; still decrypts until all data is re-encrypted, then deleted. */
    case Retiring = 'retiring';
}
