<?php

declare(strict_types=1);

namespace Keystead\Vault;

use Keystead\Identity\Group\GroupDeleting;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;

/**
 * A deleted group takes its access rules and key shares with it; the
 * deletion is refused when it would leave items nobody can read or a
 * top-level folder without a manager.
 */
#[AsEventListener]
final readonly class GroupDeletionSubscriber
{
    public function __construct(private Vault $vault)
    {
    }

    public function __invoke(GroupDeleting $event): void
    {
        $refusal = $this->vault->forgetGroup($event->group, $event->actor);
        if (null !== $refusal) {
            $event->refuse($refusal);
        }
    }
}
