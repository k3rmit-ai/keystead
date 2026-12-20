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
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\AuthSource;
use Keystead\Tenancy\Domain\SignInPolicy;
use Keystead\Tenancy\Domain\Tenant;

/**
 * Changes a tenant's sign-in policy and its administrators' emergency
 * access, with the guards that keep the tenant reachable:
 *
 * - a directory tenant always keeps one active local tenant administrator
 *   with emergency access;
 * - directory sources become available with their directory configuration.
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
    /** Sources that can be selected in this version. */
    public const array AVAILABLE_SOURCES = [AuthSource::Local];

    public function __construct(
        private EntityManagerInterface $entityManager,
        private TenantContext $context,
        private AuditTrail $trail,
    ) {
    }

    /**
     * @return bool whether anything changed
     *
     * @throws SignInPolicyRefused
     */
    public function change(Tenant $tenant, SignInPolicy $policy, Actor $actor): bool
    {
        if (!\in_array($policy->source, self::AVAILABLE_SOURCES, true) && $policy->source !== $tenant->signInPolicy()->source) {
            throw new SignInPolicyRefused(SignInPolicyRefused::UNAVAILABLE);
        }

        $tenantId = $tenant->id();
        $outcome = $this->context->runAs($tenantId, fn (): string => $this->entityManager->wrapInTransaction(function () use ($tenantId, $policy, $actor): string {
            // Loaded again: switching the tenant context clears the entity manager.
            $tenant = $this->entityManager->find(Tenant::class, $tenantId->value, LockMode::PESSIMISTIC_WRITE);
            if (null === $tenant) {
                return SignInPolicyRefused::GONE;
            }
            $from = $tenant->signInPolicy();
            if ($from->equals($policy)) {
                return 'unchanged';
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
            // Loaded again: switching the tenant context clears the entity manager.
            $tenant = $this->entityManager->find(Tenant::class, $tenantId->value, LockMode::PESSIMISTIC_WRITE);
            $user = $this->entityManager->find(TenantUser::class, $userId, LockMode::PESSIMISTIC_WRITE);
            if (null === $tenant || null === $user) {
                return SignInPolicyRefused::GONE;
            }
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
            $this->trail->recordTenantEvent($granted ? 'account.emergency_access_granted' : 'account.emergency_access_revoked', $actor, ['username' => $user->username()], 'user', $user->id());

            return 'changed';
        }));

        return match ($outcome) {
            'changed' => true,
            'unchanged' => false,
            default => throw new SignInPolicyRefused($outcome),
        };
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
