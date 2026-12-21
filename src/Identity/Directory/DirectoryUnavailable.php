<?php

declare(strict_types=1);

namespace Keystead\Identity\Directory;

/**
 * The tenant's directory could not be asked (no server reachable, TLS
 * failed, the service account was refused). Not the user's fault: such
 * attempts do not count towards the lockout.
 */
final class DirectoryUnavailable extends \RuntimeException
{
}
