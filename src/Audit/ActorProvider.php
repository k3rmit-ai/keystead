<?php

declare(strict_types=1);

namespace Keystead\Audit;

use Symfony\Contracts\Service\ResetInterface;

/**
 * Who is acting right now, for audit records written by code that does
 * not know its caller (event subscribers of tenant lifecycle events and
 * the like).
 *
 * On the command line the operating system user. Web requests that change
 * something on behalf of a signed-in person wrap the change in actingAs()
 * so the record names that person; without it the actor is "system/web".
 */
final class ActorProvider implements ResetInterface
{
    private ?Actor $override = null;

    public function current(): Actor
    {
        return $this->override ?? (\PHP_SAPI === 'cli' ? Actor::cli() : Actor::system('web'));
    }

    /**
     * Runs $operation with $actor as the current actor.
     *
     * @template T
     *
     * @param callable(): T $operation
     *
     * @return T
     */
    public function actingAs(Actor $actor, callable $operation): mixed
    {
        $previous = $this->override;
        $this->override = $actor;
        try {
            return $operation();
        } finally {
            $this->override = $previous;
        }
    }

    public function reset(): void
    {
        $this->override = null;
    }
}
