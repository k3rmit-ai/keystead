<?php

declare(strict_types=1);

namespace Keystead\Tenancy\Key;

use Symfony\Component\DependencyInjection\Attribute\AutoconfigureTag;

/**
 * Stores data encrypted with tenant keys (TenantKeys::encrypt()). Rotation
 * calls it to re-encrypt that data with the new key before the old key is
 * deleted. Both methods run inside the tenant's context.
 */
#[AutoconfigureTag(self::TAG)]
interface TenantKeyDependent
{
    public const string TAG = 'keystead.tenant_key_dependent';

    /**
     * Re-encrypts at most $limit values that use key $version with the
     * active key (decrypt with TenantKeys::decrypt(), encrypt with
     * TenantKeys::encrypt()) and flushes. Returns how many were changed.
     */
    public function reencrypt(int $version, int $limit): int;

    /**
     * How many values still use key $version.
     */
    public function countUsing(int $version): int;
}
