<?php

declare(strict_types=1);

namespace Keystead\Identity\Security;

use Doctrine\DBAL\LockMode;
use Doctrine\ORM\EntityManagerInterface;
use Keystead\Audit\Actor;
use Keystead\Audit\AuditTrail;
use Keystead\Identity\Account\AccountOrigin;
use Keystead\Identity\Account\AccountStatus;
use Keystead\Identity\Account\TenantRole;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Directory\DirectoryAuthenticator;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\SignInPolicy;
use Keystead\Tenancy\Domain\Tenant;

/**
 * Changes a tenant's sign-in policy and its administrators' emergency
 * access, with the guards that keep the tenant reachable:
 *
 * - a directory tenant always keeps one active local tenant administrator
 *   with emergency access;
 * - a directory source can be chosen once that directory is configured for
 *   the tenant (keystead:directory:configure).
 *
 * The entities passed in are only read for their ids: switching the tenant
 * context clears the entity manager, so load them again after a change.
 *
 * Changes lock the tenant row, so two administrators cannot each remove
 * the other's emergency access at the same time. Every change is recorded
 * in the tenant's and the platform's audit chain.
 */
final readonly class SignInSettings
{
    public function __construct(
        private EntityManagerInterface $entityManager,
        private TenantContext $context,
        private AuditTrail $trail,
        private DirectoryAuthenticator $directory,
    ) {
    }

    /**
     * Applies $change to the tenant's current policy, read under the row
     * lock, so concurrent changes of other settings are not overwritten.
     *
     * @param \Closure(SignInPolicy): SignInPolicy $change
     *
     * @return bool whether anything changed
     *
     * @throws SignInPolicyRefused
     * @throws \InvalidArgumentException from $change, for invalid values
     */
    public function change(Tenant $tenant, \Closure $change, Actor $actor): bool
    {
        $tenantId = $tenant->id();
        $outcome = $this->context->runAs($tenantId, fn (): string => $this->entityManager->wrapInTransaction(function () use ($tenantId, $change, $actor): string {
            $tenant = $this->lockedTenant($tenantId->value);
            if (null === $tenant) {
                return SignInPolicyRefused::GONE;
            }
            $from = $tenant->signInPolicy();
            $policy = $change($from);
            if ($from->equals($policy)) {
                return 'unchanged';
            }
            if ($policy->source !== $from->source && $policy->source->isDirectory() && !$this->directory->isConfigured($policy->source)) {
                return SignInPolicyRefused::UNAVAILABLE;
            }
            if ($policy->source->isDirectory() && 0 === $this->emergencyAdministrators()) {
                return SignInPolicyRefused::NO_EMERGENCY_ADMIN;
            }
            $tenant->changeSignInPolicy($policy);
            $this->entityManager->flush();
            // "password" in a context name is refused by the audit log, so the length goes in as minimum_length.
            $context = [
                'prefix' => $tenant->prefix()->value,
                'from_source' => $from->source->value,
                'source' => $policy->source->value,
                'extra_local_accounts' => $policy->extraLocalAccounts,
                'require_second_factor' => $policy->requireSecondFactor,
                'minimum_length' => $policy->minPasswordLength,
                'passkey_sign_in' => $policy->passkeySignIn,
            ];
            $this->trail->recordTenantEvent('tenant.sign_in_policy_changed', $actor, $context, 'tenant', $tenant->id()->value);
            $this->trail->recordPlatformEvent('tenant.sign_in_policy_changed', $actor, $context, 'tenant', $tenant->id()->value);

            return 'changed';
        }));

        return match ($outcome) {
            'changed' => true,
            'unchanged' => false,
            default => throw new SignInPolicyRefused($outcome),
        };
    }

    /**
     * @return bool whether anything changed
     *
     * @throws SignInPolicyRefused       when the last emergency administrator of a directory tenant would lose it
     * @throws \InvalidArgumentException when the account cannot have emergency access
     */
    public function setEmergencyAccess(Tenant $tenant, TenantUser $user, bool $granted, Actor $actor): bool
    {
        if (!$user->tenantId()->equals($tenant->id())) {
            throw new \InvalidArgumentException('The account belongs to another tenant.');
        }

        $tenantId = $tenant->id();
        $userId = $user->id();
        $outcome = $this->context->runAs($tenantId, fn (): string => $this->entityManager->wrapInTransaction(function () use ($tenantId, $userId, $granted, $actor): string {
            $tenant = $this->lockedTenant($tenantId->value);
            $user = $this->entityManager->find(TenantUser::class, $userId);
            if (null === $tenant || null === $user) {
                return SignInPolicyRefused::GONE;
            }
            $this->entityManager->refresh($user, LockMode::PESSIMISTIC_WRITE);
            if ($granted === $user->hasEmergencyAccess()) {
                return 'unchanged';
            }
            if ($granted) {
                $user->grantEmergencyAccess();
            } else {
                if ($tenant->signInPolicy()->source->isDirectory() && $user->isActive() && $this->emergencyAdministrators() <= 1) {
                    return SignInPolicyRefused::NO_EMERGENCY_ADMIN;
                }
                $user->revokeEmergencyAccess();
            }
            $this->entityManager->flush();
            $action = $granted ? 'account.emergency_access_granted' : 'account.emergency_access_revoked';
            $this->trail->recordTenantEvent($action, $actor, ['username' => $user->username()], 'user', $user->id());
            // Emergency access bypasses the directory: the platform sees it too.
            $this->trail->recordPlatformEvent($action, $actor, ['prefix' => $tenant->prefix()->value, 'username' => $user->username()], 'user', $user->id());

            return 'changed';
        }));

        return match ($outcome) {
            'changed' => true,
            'unchanged' => false,
            default => throw new SignInPolicyRefused($outcome),
        };
    }

    /**
     * The tenant, locked and read again from the database: the entity may
     * already be managed (and stale) when the context did not change, and
     * switching the context clears the entity manager.
     */
    private function lockedTenant(string $id): ?Tenant
    {
        $tenant = $this->entityManager->find(Tenant::class, $id);
        if (null !== $tenant) {
            $this->entityManager->refresh($tenant, LockMode::PESSIMISTIC_WRITE);
        }

        return $tenant;
    }

    /**
     * Active local tenant administrators with emergency access in the
     * current tenant.
     */
    private function emergencyAdministrators(): int
    {
        return (int) $this->entityManager->createQueryBuilder()
            ->select('COUNT(u.id)')
            ->from(TenantUser::class, 'u')
            ->where('u.emergencyAccess = true')
            ->andWhere('u.role = :role')
            ->andWhere('u.origin = :origin')
            ->andWhere('u.status = :status')
            ->setParameter('role', TenantRole::TenantAdmin)
            ->setParameter('origin', AccountOrigin::Local)
            ->setParameter('status', AccountStatus::Active)
            ->getQuery()
            ->getSingleScalarResult();
    }
}
