<?php

declare(strict_types=1);

namespace Keystead\Directory\Sync;

use Keystead\Directory\DirectoryMappings;
use Keystead\Directory\Domain\EntraConnection;
use Keystead\Directory\Entra\EntraDirectory;
use Keystead\Identity\Directory\DirectoryUnavailable;

/**
 * The state of a Microsoft Entra ID for the synchronisation (ADR 0026):
 * every user through Graph, and the transitive members of every mapped
 * group. Read in full each time, so nothing depends on stored delta state.
 */
final readonly class EntraSyncReader
{
    public function __construct(
        private EntraDirectory $directory,
        private DirectoryMappings $mappings,
    ) {
    }

    /**
     * @throws DirectoryUnavailable
     */
    public function read(EntraConnection $connection): SyncSnapshot
    {
        $users = [];
        $ambiguous = [];
        foreach ($this->directory->users($connection) as $user) {
            $id = $user->identity->externalId;
            if (isset($users[$id]) || isset($ambiguous[$id])) {
                $ambiguous[$id] = true;
                unset($users[$id]);
                continue;
            }
            $users[$id] = $user;
        }

        $mappings = $this->mappings->all();
        $memberOf = [];
        $missing = [];
        $followed = [];
        foreach ($mappings as $mapping) {
            $group = $this->directory->group($connection, $mapping->directoryGroupId());
            $members = null === $group ? null : $this->directory->members($connection, $group->id);
            if (null === $group || null === $members || [] === $members) {
                // Gone, or read as empty (a missing permission more often
                // than intended): roles and groups stay as they are.
                $missing[] = $mapping->directoryGroupName();
                continue;
            }
            foreach ($members as $id) {
                $memberOf[$id][] = $mapping->directoryGroupId();
            }
            $followed[] = [$mapping, $group];
        }

        return new SyncSnapshot($users, $ambiguous, $mappings, $memberOf, $missing, $followed);
    }
}
