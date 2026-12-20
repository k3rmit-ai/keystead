<?php

declare(strict_types=1);

namespace Keystead\Vault\Message;

/**
 * Renews the key shares of every item of the tenant named by the message's
 * TenantStamp, for example after the administrator visibility changed.
 */
final readonly class ResealVault
{
    public function __construct(public string $reason)
    {
    }
}
