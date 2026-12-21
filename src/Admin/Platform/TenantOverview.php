<?php

declare(strict_types=1);

namespace Keystead\Admin\Platform;

use Doctrine\DBAL\Connection;
use Doctrine\ORM\EntityManagerInterface;
use Keystead\Identity\Account\TenantRole;
use Keystead\Identity\Account\TenantUser;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\Tenant;

/**
 * What the platform pages show about tenants: user numbers across all
 * tenants (one grouped query, no tenant data beyond counts) and the
 * administrators of one tenant (read inside that tenant's context).
 */
final readonly class TenantOverview
{
    public function __construct(
        private Connection $connection,
        private EntityManagerInterface $entityManager,
        private TenantContext $context,
    ) {
    }

    /**
     * @return array<string, int> tenant id => number of accounts
     */
    public function userCounts(): array
    {
        $counts = [];
        foreach ($this->connection->fetchAllAssociative('SELECT tenant_id, COUNT(*) AS users FROM users GROUP BY tenant_id') as $row) {
            if (\is_string($row['tenant_id'] ?? null) && is_numeric($row['users'] ?? null)) {
                $counts[$row['tenant_id']] = (int) $row['users'];
            }
        }

        return $counts;
    }

    /**
     * The tenant's administrators. Runs in the tenant's context, which
     * clears the entity manager: callers reload entities they keep.
     *
     * @return list<array{username: string, display_name: string, active: bool, activation_pending: bool, second_factor: bool, emergency: bool, origin: string}>
     */
    public function administrators(Tenant $tenant): array
    {
        return $this->context->runAs($tenant->id(), function (): array {
            $admins = $this->entityManager->getRepository(TenantUser::class)->findBy(['role' => TenantRole::TenantAdmin], ['usernameCanonical' => 'ASC'], 100);

            return array_map(static fn (TenantUser $user): array => [
                'username' => $user->username(),
                'display_name' => $user->displayName(),
                'active' => $user->isActive(),
                'activation_pending' => $user->isActivationPending(),
                'second_factor' => $user->hasSecondFactor(),
                'emergency' => $user->hasEmergencyAccess(),
                'origin' => $user->origin()->value,
            ], $admins);
        });
    }
}
