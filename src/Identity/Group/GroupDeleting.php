<?php

declare(strict_types=1);

namespace Keystead\Identity\Group;

use Keystead\Audit\Actor;

/**
 * Dispatched inside the deleting transaction, after the tenant's folder tree
 * may be locked and before the group and its key pair are removed. Modules
 * that refer to groups (the vault's access rules) clean up here, or refuse.
 */
final class GroupDeleting
{
    private ?string $refusal = null;

    public function __construct(public readonly Group $group, public readonly Actor $actor)
    {
    }

    /**
     * @param GroupInUse::* $reason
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
