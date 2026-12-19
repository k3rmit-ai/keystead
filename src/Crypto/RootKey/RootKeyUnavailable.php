<?php

declare(strict_types=1);

namespace Keystead\Crypto\RootKey;

/**
 * The root key file is missing, unreadable, too permissive or malformed.
 * Messages name the file and the problem, never key material.
 */
final class RootKeyUnavailable extends \RuntimeException
{
}
