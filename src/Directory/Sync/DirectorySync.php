<?php

declare(strict_types=1);

namespace Keystead\Directory\Sync;

use Doctrine\DBAL\Exception as DbalException;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\EntityManagerInterface;
use Doctrine\ORM\EntityNotFoundException;
use Keystead\Audit\Actor;
use Keystead\Audit\AuditTrail;
use Keystead\Directory\DirectoryConnections;
use Keystead\Directory\DirectoryEntries;
use Keystead\Directory\DirectoryGroups;
use Keystead\Directory\DirectoryMappings;
use Keystead\Directory\DirectoryUser;
use Keystead\Directory\Domain\DirectoryConnection;
use Keystead\Directory\Domain\DirectoryGroupMapping;
use Keystead\Directory\Domain\MembershipLookup;
use Keystead\Directory\Ldap\LdapClient;
use Keystead\Directory\LdapDirectory;
use Keystead\Identity\Account\AccountOrigin;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Directory\DirectoryAccounts;
use Keystead\Identity\Directory\DirectoryAssignment;
use Keystead\Identity\Directory\DirectoryUnavailable;
use Keystead\Identity\Group\GroupMembership;
use Keystead\Identity\Group\GroupSource;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\TenantRepository;
use Psr\Clock\ClockInterface;
use Symfony\Component\Lock\LockFactory;

/**
 * Brings the current tenant's directory accounts in line with the
 * directory (ADR 0025), every 15 minutes and on demand:
 *
 * - people the directory no longer has, or no longer lets sign in, lose
 *   access (offboarding, audited per person); they get it back when the
 *   directory lets them sign in again, unless an administrator disabled
 *   them;
 * - name, display name and e-mail address follow the directory;
 * - roles and mirrored groups follow the mapped directory groups.
 *
 * Safety first: the whole directory is read before anything changes. When
 * it cannot be read completely, or more accounts would lose access than
 * the connection allows, or more would lose a role or a mirrored group,
 * or the directory reports no users at all, nothing changes and the run is
 * reported. When a mapped group has disappeared or reads as empty, roles
 * and groups stay as they are (only offboarding and profiles are applied)
 * until the mapping is fixed.
 *
 * Accounts are not created here: people get one at their first sign-in.
 */
final readonly class DirectorySync
{
    public function __construct(
        private DirectoryConnections $connections,
        private LdapDirectory $directory,
        private DirectoryEntries $entries,
        private DirectoryGroups $groups,
        private DirectoryMappings $mappings,
        private DirectoryAccounts $accounts,
        private TenantRepository $tenants,
        private TenantContext $context,
        private EntityManagerInterface $entityManager,
        private AuditTrail $trail,
        private LockFactory $locks,
        private ClockInterface $clock,
    ) {
    }

    /**
     * @param bool $allowMassChange apply even when more accounts lose access or a role or group than allowed
     */
    public function run(Actor $actor, bool $dryRun = false, bool $allowMassChange = false): SyncReport
    {
        $tenant = $this->tenants->find($this->context->current());
        $connection = $this->connections->current();
        if (null === $tenant || null === $connection || $tenant->signInPolicy()->source !== $connection->type()) {
            return SyncReport::skipped('no_directory_sign_in');
        }
        $lock = $this->locks->createLock('keystead.directory_sync.'.$tenant->id()->value, 3600);
        if (!$lock->acquire()) {
            return SyncReport::skipped('already_running');
        }
        try {
            try {
                $plan = $this->plan($connection);
            } catch (DirectoryUnavailable $e) {
                return $this->finish($connection, $actor, new SyncReport(SyncReport::FAILED, self::reason($e), $dryRun), $dryRun);
            }
            $report = $this->report($plan, $connection, SyncReport::OK, '', $dryRun);
            $halt = match (true) {
                $allowMassChange => null,
                0 === $plan->directoryUsers && $plan->activeAccounts > 0 => 'directory_empty',
                \count($plan->departures) > $report->allowedDepartures => 'too_many_departures',
                $plan->demotions > $report->allowedDepartures => 'too_many_demotions',
                default => null,
            };
            if (null !== $halt) {
                return $this->finish($connection, $actor, $this->report($plan, $connection, SyncReport::HALTED, $halt, $dryRun), $dryRun);
            }
            if (!$dryRun) {
                $report = $this->apply($plan, $connection, $actor);
            }

            return $this->finish($connection, $actor, $report, $dryRun, $allowMassChange);
        } finally {
            $lock->release();
        }
    }

    /**
     * Reads the directory and works out every change, without making one.
     *
     * @throws DirectoryUnavailable
     */
    private function plan(DirectoryConnection $connection): SyncPlan
    {
        $client = $this->directory->open($connection);
        try {
            [$users, $ambiguous, $byKey] = $this->users($client, $connection);
            $mappings = $this->mappings->all();
            $memberOf = [];
            $missing = [];
            $followed = [];
            $allGroups = null;
            foreach ($mappings as $mapping) {
                $group = $this->groups->findById($client, $connection, $mapping->directoryGroupId());
                if (null === $group) {
                    $missing[] = $mapping->directoryGroupName();
                    continue;
                }
                if (MembershipLookup::MemberDn === $connection->membershipLookup()) {
                    $allGroups ??= $this->groups->allGroups($client, $connection);
                }
                $members = $this->groups->membersOf($client, $connection, $group, $allGroups);
                if ([] === $members->ids && [] === $members->keys) {
                    // Read as empty: more often a missing read right or a
                    // mistake than intended; treated like a missing group.
                    $missing[] = $mapping->directoryGroupName();
                    continue;
                }
                foreach ($members->ids as $id) {
                    $memberOf[$id][] = $mapping->directoryGroupId();
                }
                foreach ($members->keys as $key) {
                    if (isset($byKey[$key])) {
                        $memberOf[$byKey[$key]][] = $mapping->directoryGroupId();
                    }
                }
                $followed[] = [$mapping, $group];
            }
        } finally {
            $client->close();
        }

        $plan = $this->compare($users, $ambiguous, $mappings, $memberOf, $missing);
        $plan->followed = $followed;

        return $plan;
    }

    /**
     * Every user below the base DN, by stable id; ids that occur twice are
     * left alone (neither changed nor offboarded).
     *
     * @return array{array<string, DirectoryUser>, array<string, true>, array<string, string>} users, ambiguous ids, user id per normalised DN or lower-case login
     *
     * @throws DirectoryUnavailable
     */
    private function users(LdapClient $client, DirectoryConnection $connection): array
    {
        $users = [];
        $ambiguous = [];
        foreach ($client->search($connection->baseDn(), $connection->userFilter(), $this->entries->userAttributes($connection), complete: true) as $entry) {
            $user = $this->entries->user($entry, $connection);
            if (null === $user) {
                continue;
            }
            $id = $user->identity->externalId;
            if (isset($users[$id]) || isset($ambiguous[$id])) {
                $ambiguous[$id] = true;
                unset($users[$id]);
                continue;
            }
            $users[$id] = $user;
        }
        $byKey = [];
        $collisions = [];
        foreach ($users as $id => $user) {
            $key = MembershipLookup::MemberUid === $connection->membershipLookup() ? mb_strtolower($user->identity->username) : DirectoryEntries::normalizeDn($user->dn);
            if (isset($byKey[$key])) {
                // Two people behind one login name: nobody gets its memberships.
                $collisions[$key] = true;
            }
            $byKey[$key] = $id;
        }
        $byKey = array_diff_key($byKey, $collisions);

        return [$users, $ambiguous, $byKey];
    }

    /**
     * @param array<string, DirectoryUser> $users
     * @param array<string, true>          $ambiguous
     * @param list<DirectoryGroupMapping>  $mappings
     * @param array<string, list<string>>  $memberOf  directory group ids per user id
     * @param list<string>                 $missing
     */
    private function compare(array $users, array $ambiguous, array $mappings, array $memberOf, array $missing): SyncPlan
    {
        $current = $this->currentMemberships();
        $plan = new SyncPlan(\count($users), $missing);
        /** @var list<TenantUser> $accounts */
        $accounts = $this->entityManager->getRepository(TenantUser::class)->findBy(['origin' => AccountOrigin::Directory]);
        foreach ($accounts as $account) {
            $id = (string) $account->externalId();
            if (isset($ambiguous[$id])) {
                continue;
            }
            if ($account->isActive()) {
                ++$plan->activeAccounts;
            }
            $user = $users[$id] ?? null;
            if (null === $user || !$user->usable) {
                if ($account->isActive()) {
                    $plan->departures[] = [$account, null === $user ? 'gone' : 'disabled'];
                }
                continue;
            }
            if ($account->isDisabledByDirectory()) {
                $plan->returns[] = $account;
            }
            $identity = $user->identity;
            if (!$account->matchesDirectory($identity)) {
                $plan->profiles[] = [$account, $identity];
            }
            if ([] === $missing) {
                $assignment = DirectoryMappings::assignment($mappings, $memberOf[$id] ?? []);
                $groups = $current[$account->id()] ?? [];
                if (self::differs($account, $assignment, $groups)) {
                    $plan->assignments[] = [$account, $assignment];
                    if ((null !== $assignment->role && $assignment->role->rank() < $account->role()->rank())
                        || [] !== array_diff_key($groups, array_fill_keys($assignment->groupIds, true))) {
                        ++$plan->demotions;
                    }
                }
            }
        }

        return $plan;
    }

    private function apply(SyncPlan $plan, DirectoryConnection $connection, Actor $actor): SyncReport
    {
        // Mapped groups the directory renamed or moved.
        foreach ($plan->followed as [$mapping, $group]) {
            $this->mappings->follow($mapping, $group);
        }
        $departed = [];
        $returned = [];
        $profiles = 0;
        $assignments = 0;
        $skipped = 0;
        $steps = [];
        foreach ($plan->departures as [$account, $reason]) {
            $steps[] = function () use ($account, $reason, $actor, &$departed): void {
                if ($this->accounts->disableByDirectory($account, $reason, $actor)) {
                    $departed[] = $account->username();
                }
            };
        }
        foreach ($plan->returns as $account) {
            $steps[] = function () use ($account, $actor, &$returned): void {
                if ($this->accounts->enableByDirectory($account, $actor)) {
                    $returned[] = $account->username();
                }
            };
        }
        foreach ($plan->profiles as [$account, $identity]) {
            $steps[] = function () use ($account, $identity, $actor, &$profiles): void {
                $profiles += $this->accounts->refreshProfile($account, $identity, $actor) ? 1 : 0;
            };
        }
        foreach ($plan->assignments as [$account, $assignment]) {
            $steps[] = function () use ($account, $assignment, $actor, &$assignments): void {
                $assignments += $this->accounts->assign($account, $assignment, $actor) ? 1 : 0;
            };
        }
        foreach ($steps as $step) {
            try {
                $step();
            } catch (EntityNotFoundException|DbalException) {
                // The account was deleted or renamed meanwhile; the next run sees it as it is now.
                if (!$this->entityManager->isOpen()) {
                    return new SyncReport(SyncReport::FAILED, 'interrupted', false, $plan->directoryUsers, $plan->activeAccounts, $departed, $connection->maxDepartures($plan->activeAccounts), $returned, $profiles, $assignments, $plan->missingGroups);
                }
                ++$skipped;
            }
        }

        return new SyncReport(SyncReport::OK, $skipped > 0 ? 'skipped_'.$skipped : '', false, $plan->directoryUsers, $plan->activeAccounts, $departed, $connection->maxDepartures($plan->activeAccounts), $returned, $profiles, $assignments, $plan->missingGroups);
    }

    private function report(SyncPlan $plan, DirectoryConnection $connection, string $status, string $reason, bool $dryRun): SyncReport
    {
        return new SyncReport(
            $status,
            $reason,
            $dryRun,
            $plan->directoryUsers,
            $plan->activeAccounts,
            array_map(static fn (array $departure): string => $departure[0]->username(), $plan->departures),
            $connection->maxDepartures($plan->activeAccounts),
            array_map(static fn (TenantUser $account): string => $account->username(), $plan->returns),
            \count($plan->profiles),
            \count($plan->assignments),
            $plan->missingGroups,
            $plan->demotions,
        );
    }

    private function finish(DirectoryConnection $connection, Actor $actor, SyncReport $report, bool $dryRun, bool $override = false): SyncReport
    {
        if ($dryRun) {
            return $report;
        }
        if ($this->entityManager->isOpen()) {
            $this->entityManager->wrapInTransaction(function () use ($connection, $report): void {
                $connection->recordSync($report->status, $report->summary(), $this->clock->now());
                $this->entityManager->flush();
            });
        } else {
            $this->entityManager->getConnection()->update('directory_connections', [
                'last_sync_at' => $this->clock->now(),
                'last_sync_status' => $report->status,
                'last_sync_summary' => $report->summary(),
            ], ['id' => $connection->id(), 'tenant_id' => $connection->tenantId()->value], ['last_sync_at' => Types::DATETIME_IMMUTABLE, 'last_sync_summary' => Types::JSON]);
        }
        $action = match ($report->status) {
            SyncReport::OK => 'directory.synchronised',
            SyncReport::HALTED => 'directory.sync_halted',
            default => 'directory.sync_failed',
        };
        $context = $report->summary();
        if ($override) {
            $context['limits_overridden'] = true;
        }
        if ([] !== $report->missingGroups) {
            $context['missing'] = mb_substr(implode(', ', $report->missingGroups), 0, 500);
        }
        $this->trail->recordTenantEvent($action, $actor, $context, 'directory', $connection->id());

        return $report;
    }

    /**
     * @return array<string, array<string, true>> ids of mirrored groups per user id
     */
    private function currentMemberships(): array
    {
        /** @var list<array{user: string, grp: string}> $rows */
        $rows = $this->entityManager->createQueryBuilder()
            ->select('IDENTITY(m.user) AS user', 'IDENTITY(m.group) AS grp')->from(GroupMembership::class, 'm')->join('m.group', 'g')
            ->where('g.source = :source')->setParameter('source', GroupSource::Directory->value)
            ->getQuery()->getArrayResult();
        $current = [];
        foreach ($rows as $row) {
            $current[$row['user']][$row['grp']] = true;
        }

        return $current;
    }

    /**
     * @param array<string, true> $groups the account's current mirrored groups
     */
    private static function differs(TenantUser $account, DirectoryAssignment $assignment, array $groups): bool
    {
        if (null !== $assignment->role && $assignment->role !== $account->role()) {
            return true;
        }
        $wanted = array_fill_keys($assignment->groupIds, true);
        ksort($wanted);
        ksort($groups);

        return array_keys($wanted) !== array_keys($groups);
    }

    private static function reason(\Throwable $e): string
    {
        return mb_substr((string) preg_replace('/[\x00-\x1F\x7F]+/', ' ', $e->getMessage()), 0, 190);
    }
}
