<?php

declare(strict_types=1);

namespace Keystead\Tenancy\Key;

use Symfony\Component\DependencyInjection\Attribute\AutoconfigureTag;

/**
 * Stores data encrypted with tenant keys (TenantKeys::encrypt()). Rotation
 * calls it to re-encrypt that data with the new key before the old key is
 * deleted. Both methods run inside the tenant's context.
 *
 * Requirements, because rotation deletes the old key based on countUsing():
 * - the stored key version must come from the ciphertext itself
 *   (TenantKeys::versionOf()), never be tracked separately by hand;
 * - reencrypt() must not overwrite concurrent changes: update a value only
 *   if it still holds the ciphertext that was read (compare-and-set), or
 *   lock the rows.
 */
#[AutoconfigureTag(self::TAG)]
interface TenantKeyDependent
{
    public const string TAG = 'keystead.tenant_key_dependent';

    /**
     * Re-encrypts at most $limit values that use key $version with the
     * active key (decrypt with TenantKeys::decrypt(), encrypt with
     * TenantKeys::encrypt()) and flushes. Returns how many were changed.
     * Rotation stops with an error when countUsing() does not go down.
     */
    public function reencrypt(int $version, int $limit): int;

    /**
     * How many values still use key $version.
     */
    public function countUsing(int $version): int;
}
