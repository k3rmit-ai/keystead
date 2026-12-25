<?php

declare(strict_types=1);

namespace Keystead\Admin\Http;

use Doctrine\DBAL\Connection;
use Doctrine\ORM\EntityManagerInterface;
use Keystead\Directory\DirectoryConnections;
use Keystead\Directory\Entra\EntraConnections;
use Keystead\Identity\Security\StepUp;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\TenantRepository;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Http\Attribute\IsGranted;

/**
 * Start page of the tenant administration: what needs attention at a
 * glance (accounts, groups, sign-in, directory, audit log).
 */
#[IsGranted('ROLE_TENANT_ADMIN')]
final class SettingsHomeController extends TenantAdminHttp
{
    public function __construct(
        EntityManagerInterface $entityManager,
        TenantRepository $tenants,
        TenantContext $context,
        StepUp $stepUp,
        private readonly Connection $connection,
        private readonly DirectoryConnections $directories,
        private readonly EntraConnections $entra,
    ) {
        parent::__construct($entityManager, $tenants, $context, $stepUp);
    }

    #[Route('/settings', name: 'settings', methods: ['GET'])]
    public function __invoke(): Response
    {
        $this->administrator();
        $tenant = $this->tenant();
        $counts = $this->connection->fetchAssociative(
            'SELECT COUNT(*) AS total,'
            ." SUM(CASE WHEN status <> 'active' THEN 1 ELSE 0 END) AS disabled,"
            .' SUM(CASE WHEN activation_pending = ? THEN 1 ELSE 0 END) AS pending,'
            .' SUM(CASE WHEN locked_until IS NOT NULL AND locked_until > ? THEN 1 ELSE 0 END) AS locked'
            .' FROM users WHERE tenant_id = ?',
            [true, gmdate('Y-m-d H:i:s'), $tenant->id()->value],
            ['boolean', 'string', 'string'],
        );
        $number = static fn (string $key): int => \is_array($counts) && is_numeric($counts[$key] ?? null) ? (int) $counts[$key] : 0;
        $directory = $this->entra->current() ?? $this->directories->current();
        $groups = $this->connection->fetchOne('SELECT COUNT(*) FROM user_groups WHERE tenant_id = ?', [$tenant->id()->value]);

        return $this->page('settings/home.html.twig', [
            'tenant' => $tenant,
            'users' => ['total' => $number('total'), 'disabled' => $number('disabled'), 'pending' => $number('pending'), 'locked' => $number('locked')],
            'groups' => is_numeric($groups) ? (int) $groups : 0,
            'directory' => null === $directory ? null : [
                'last_sync_at' => $directory->lastSyncAt(),
                'last_sync_status' => $directory->lastSyncStatus(),
            ],
            'beta' => \in_array($tenant->signInPolicy()->source->value, ['active_directory', 'entra'], true),
        ]);
    }
}
