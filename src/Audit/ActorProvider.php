<?php

declare(strict_types=1);

namespace Keystead\Audit;

/**
 * Who is acting right now. On the command line the operating system user;
 * web requests will provide the signed-in user once login exists.
 */
final class ActorProvider
{
    public function current(): Actor
    {
        return \PHP_SAPI === 'cli' ? Actor::cli() : Actor::system('web');
    }
}
