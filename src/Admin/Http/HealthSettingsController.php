<?php

declare(strict_types=1);

namespace Keystead\Admin\Http;

use Doctrine\DBAL\LockMode;
use Doctrine\ORM\EntityManagerInterface;
use Keystead\Audit\AuditTrail;
use Keystead\Identity\Password\BreachedPasswords;
use Keystead\Identity\Security\StepUp;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\AdminVisibility;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tenancy\TenantRepository;
use Keystead\Vault\Health\HealthReport;
use Keystead\Vault\Health\RefreshPasswordHealth;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Messenger\MessageBusInterface;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Http\Attribute\IsGranted;

/**
 * Password health of the whole tenant for its administrators (ADR 0040):
 * counts always; item titles only under administrator visibility "allow"
 * (decision of 2026-12-23). Where the installation checks passwords
 * online, the administrator decides whether vault passwords are checked
 * too (off by default), with a second-factor confirmation.
 */
final class HealthSettingsController extends TenantAdminHttp
{
    public function __construct(
        EntityManagerInterface $entityManager,
        TenantRepository $tenants,
        TenantContext $context,
        StepUp $stepUp,
        private readonly HealthReport $report,
        private readonly BreachedPasswords $breaches,
        private readonly AuditTrail $trail,
        private readonly MessageBusInterface $bus,
    ) {
        parent::__construct($entityManager, $tenants, $context, $stepUp);
    }

    #[Route('/settings/health', name: 'settings_health', methods: ['GET', 'POST'])]
    #[IsGranted('ROLE_TENANT_ADMIN')]
    public function __invoke(Request $request): Response
    {
        [$account, $admin] = $this->administrator();
        $tenant = $this->tenant();
        $error = null;
        if ($request->isMethod('POST') && $this->breaches->isOnline()) {
            $error = $this->precheck($request, $account, $admin, 'settings_health', 'vault_breach_check');
            if (null === $error) {
                $enabled = '1' === $request->request->get('online');
                $this->entityManager->wrapInTransaction(function () use ($tenant, $enabled, $account): void {
                    $locked = $this->entityManager->find(Tenant::class, $tenant->id()->value, LockMode::PESSIMISTIC_WRITE);
                    if ($locked instanceof Tenant && $locked->vaultBreachCheck() !== $enabled) {
                        $locked->changeVaultBreachCheck($enabled);
                        $this->entityManager->flush();
                        $this->trail->recordTenantEvent('tenant.vault_breach_check_changed', self::actor($account), ['enabled' => $enabled], 'tenant', $tenant->id()->value);
                        $this->trail->recordPlatformEvent('tenant.vault_breach_check_changed', self::actor($account), ['prefix' => $tenant->prefix()->value, 'enabled' => $enabled], 'tenant', $tenant->id()->value);
                        // Check the passwords now rather than within the hour.
                        $this->bus->dispatch(new RefreshPasswordHealth());
                    }
                });
                $this->addFlash('success', 'settings.sign_in.saved');

                return $this->redirectToRoute('settings_health', status: Response::HTTP_SEE_OTHER);
            }
        }
        $listItems = AdminVisibility::Allow === $tenant->adminVisibility();

        return $this->noStore($this->render('settings/health.html.twig', [
            'report' => $this->report->forTenant($listItems),
            'list_items' => $listItems,
            'online' => $this->breaches->isOnline(),
            'offline' => $this->breaches->enabled() && !$this->breaches->isOnline(),
            'checked_online' => $tenant->vaultBreachCheck(),
            'error' => $error,
            'step_up_needed' => !$this->stepUp->isRecent($request->getSession(), $account->accountId),
        ], new Response(status: null === $error ? Response::HTTP_OK : Response::HTTP_UNPROCESSABLE_ENTITY)));
    }
}
