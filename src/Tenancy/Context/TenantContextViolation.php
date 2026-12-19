<?php

declare(strict_types=1);

namespace Keystead\Tenancy\Context;

/**
 * Code tried to leave or switch the current tenant implicitly, or to write
 * an entity that belongs to a different tenant than the current one.
 */
final class TenantContextViolation extends \LogicException
{
}
