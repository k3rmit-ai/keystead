<?php

declare(strict_types=1);

namespace Keystead\Tenancy\Key;

/**
 * The tenant has no key of the requested version (never created, or already
 * deleted after a rotation or with the tenant).
 */
final class TenantKeyMissing extends \RuntimeException
{
}
