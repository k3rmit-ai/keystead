<?php

declare(strict_types=1);

namespace Keystead\Vault;

use Keystead\Identity\Account\UserDeleting;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;

/**
 * A deleted user takes their personal folders, access rules and key shares
 * with them; the deletion is refused when it would leave items nobody can
 * read or a top-level folder without a manager.
 */
#[AsEventListener]
final readonly class UserDeletionSubscriber
{
    public function __construct(private Vault $vault)
    {
    }

    public function __invoke(UserDeleting $event): void
    {
        $refusal = $this->vault->forgetUser($event->user, $event->actor);
        if (null !== $refusal) {
            $event->refuse($refusal);
        }
    }
}
