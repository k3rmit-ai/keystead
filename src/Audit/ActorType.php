<?php

declare(strict_types=1);

namespace Keystead\Audit;

enum ActorType: string
{
    /** A signed-in user of a tenant. */
    case User = 'user';

    /** A platform administrator. */
    case PlatformAdmin = 'platform_admin';

    /** Someone on the server's command line. */
    case Cli = 'cli';

    /** Keystead itself (background jobs, automatic updates). */
    case System = 'system';
}
