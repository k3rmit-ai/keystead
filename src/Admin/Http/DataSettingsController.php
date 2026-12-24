<?php

declare(strict_types=1);

namespace Keystead\Admin\Http;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Identity\Security\StepUp;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\TenantRepository;
use Keystead\Vault\Retention\VersionRetention;
use Keystead\Vault\Scan\ClamdScanner;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Http\Attribute\IsGranted;

/**
 * Data and retention: how long older item versions are kept (ASVS
 * V14.2.4) and whether users may export their personal items unencrypted
 * (ADR 0044). Changing it needs a second-factor confirmation, because the
 * worker deletes versions by the new rule.
 */
final class DataSettingsController extends TenantAdminHttp
{
    public function __construct(
        EntityManagerInterface $entityManager,
        TenantRepository $tenants,
        TenantContext $context,
        StepUp $stepUp,
        private readonly VersionRetention $retention,
        private readonly ClamdScanner $scanner,
    ) {
        parent::__construct($entityManager, $tenants, $context, $stepUp);
    }

    #[Route('/settings/data', name: 'settings_data', methods: ['GET', 'POST'])]
    #[IsGranted('ROLE_TENANT_ADMIN')]
    public function edit(Request $request): Response
    {
        [$account, $admin] = $this->administrator();
        $tenant = $this->tenant();
        $error = null;
        if ($request->isMethod('POST')) {
            $count = self::optionalNumber($request, 'keep_versions', 1, 1000);
            $days = self::optionalNumber($request, 'keep_days', 30, 3650);
            $error = $this->precheck($request, $account, $admin, 'settings_data', 'data_settings')
                ?? (false === $count ? 'settings.data.error.versions' : null)
                ?? (false === $days ? 'settings.data.error.days' : null);
            if (null === $error && false !== $count && false !== $days) {
                $changed = $this->retention->changeSettings($tenant, $count, $days, self::actor($account));
                $changed = $this->retention->changePlaintextExport($tenant, '1' === $request->request->get('plaintext_export'), self::actor($account)) || $changed;
                if ($this->scanner->enabled()) {
                    $changed = $this->retention->changeAcceptUnscanned($tenant, 'accept' === $request->request->get('unscanned'), self::actor($account)) || $changed;
                }
                $this->addFlash('success', $changed ? 'settings.sign_in.saved' : 'settings.sign_in.unchanged');

                return $this->redirectToRoute('settings_data', status: Response::HTTP_SEE_OTHER);
            }
        }

        return $this->noStore($this->render('settings/data.html.twig', [
            'tenant' => $tenant,
            'scanner' => $this->scanner->enabled(),
            'error' => $error,
            'step_up_needed' => !$this->stepUp->isRecent($request->getSession(), $account->accountId),
        ], new Response(status: null === $error ? Response::HTTP_OK : Response::HTTP_UNPROCESSABLE_ENTITY)));
    }

    /**
     * Empty means "no limit" (null); false for anything else that is not a
     * whole number in range.
     */
    private static function optionalNumber(Request $request, string $name, int $min, int $max): int|false|null
    {
        $value = trim((string) $request->request->get($name, ''));
        if ('' === $value) {
            return null;
        }
        if (1 !== preg_match('/^\d{1,5}$/D', $value) || (int) $value < $min || (int) $value > $max) {
            return false;
        }

        return (int) $value;
    }
}
