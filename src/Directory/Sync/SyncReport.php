<?php

declare(strict_types=1);

namespace Keystead\Directory\Sync;

/**
 * The outcome of one directory synchronisation.
 */
final readonly class SyncReport
{
    public const string OK = 'ok';
    /** Nothing changed: too many accounts would have lost access at once. */
    public const string HALTED = 'halted';
    /** Nothing changed: the directory could not be read completely. */
    public const string FAILED = 'failed';
    /** Not run: no directory sign-in, or another run is in progress. */
    public const string SKIPPED = 'skipped';

    /**
     * @param list<string> $departed      user names that lost access (or would, in a dry run or when halted)
     * @param list<string> $returned      user names that got access back
     * @param list<string> $missingGroups mapped directory groups the directory no longer has
     */
    public function __construct(
        public string $status,
        public string $reason = '',
        public bool $dryRun = false,
        public int $directoryUsers = 0,
        public int $accounts = 0,
        public array $departed = [],
        public int $allowedDepartures = 0,
        public array $returned = [],
        public int $profileUpdates = 0,
        public int $assignmentChanges = 0,
        public array $missingGroups = [],
        /** Accounts that get a weaker role or leave a mirrored group. */
        public int $demotions = 0,
    ) {
    }

    public static function skipped(string $reason): self
    {
        return new self(self::SKIPPED, $reason);
    }

    /**
     * @return array<string, int|string>
     */
    public function summary(): array
    {
        return [
            'directory_users' => $this->directoryUsers,
            'accounts' => $this->accounts,
            'departures' => \count($this->departed),
            'allowed_departures' => $this->allowedDepartures,
            'returns' => \count($this->returned),
            'profile_updates' => $this->profileUpdates,
            'assignment_changes' => $this->assignmentChanges,
            'demotions' => $this->demotions,
            'missing_groups' => \count($this->missingGroups),
            'reason' => $this->reason,
        ];
    }
}
