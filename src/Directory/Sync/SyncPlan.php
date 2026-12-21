<?php

declare(strict_types=1);

namespace Keystead\Directory\Sync;

use Keystead\Directory\Domain\DirectoryGroup;
use Keystead\Directory\Domain\DirectoryGroupMapping;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Directory\DirectoryAssignment;
use Keystead\Identity\Directory\DirectoryIdentity;

/**
 * The changes one synchronisation would make; worked out completely before
 * the first one is made.
 *
 * @internal
 */
final class SyncPlan
{
    public int $activeAccounts = 0;
    /** Accounts that would get a weaker role or leave a mirrored group. */
    public int $demotions = 0;
    /** @var list<array{TenantUser, string}> account and reason (gone, disabled) */
    public array $departures = [];
    /** @var list<TenantUser> */
    public array $returns = [];
    /** @var list<array{TenantUser, DirectoryIdentity}> */
    public array $profiles = [];
    /** @var list<array{TenantUser, DirectoryAssignment}> */
    public array $assignments = [];
    /** @var list<array{DirectoryGroupMapping, DirectoryGroup}> */
    public array $followed = [];

    /**
     * @param list<string> $missingGroups
     */
    public function __construct(
        public readonly int $directoryUsers,
        public readonly array $missingGroups,
    ) {
    }
}
