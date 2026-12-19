<?php

declare(strict_types=1);

namespace Keystead\Crypto\RootKey;

use Symfony\Component\DependencyInjection\Attribute\AutoconfigureTag;

/**
 * Stores data protected directly by a root key (besides tenant keys).
 * keystead:key:rewrap and the release health check use it.
 */
#[AutoconfigureTag(self::TAG)]
interface RootKeyDependent
{
    public const string TAG = 'keystead.root_key_dependent';

    /**
     * Re-protects everything with the primary root key; returns how many
     * values changed. Idempotent.
     */
    public function rewrapToPrimary(): int;

    /**
     * @return list<string> ids of the root keys currently in use
     */
    public function rootKeyIdsInUse(): array;
}
