<?php

declare(strict_types=1);

namespace Keystead\Identity\Account;

use Keystead\Audit\Actor;

/**
 * Dispatched inside the transaction that deletes an account, before the
 * account and its key pair are removed. Modules that refer to users (the
 * vault: personal folders, access rules, key shares) clean up here, or
 * refuse.
 */
final class UserDeleting
{
    private ?string $refusal = null;

    public function __construct(public readonly TenantUser $user, public readonly Actor $actor)
    {
    }

    /**
     * @param UserAdministrationRefused::ORPHAN|UserAdministrationRefused::LAST_MANAGER $reason
     */
    public function refuse(string $reason): void
    {
        $this->refusal ??= $reason;
    }

    public function refusal(): ?string
    {
        return $this->refusal;
    }
}
