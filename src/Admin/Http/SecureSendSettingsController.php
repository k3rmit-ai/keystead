<?php

declare(strict_types=1);

namespace Keystead\Admin\Http;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Identity\Security\StepUp;
use Keystead\Send\SecureSends;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\TenantRepository;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Http\Attribute\IsGranted;

/**
 * Tenant administrators allow Secure Send (ADR 0038, off by default) and
 * set the longest expiry; with a second-factor confirmation (StepUp),
 * because allowing it lets data leave the organisation.
 */
final class SecureSendSettingsController extends TenantAdminHttp
{
    public function __construct(
        EntityManagerInterface $entityManager,
        TenantRepository $tenants,
        TenantContext $context,
        StepUp $stepUp,
        private readonly SecureSends $sends,
    ) {
        parent::__construct($entityManager, $tenants, $context, $stepUp);
    }

    #[Route('/settings/secure-send', name: 'settings_secure_send', methods: ['GET', 'POST'])]
    #[IsGranted('ROLE_TENANT_ADMIN')]
    public function edit(Request $request): Response
    {
        [$account, $admin] = $this->administrator();
        $tenant = $this->tenant();
        $error = null;
        if ($request->isMethod('POST')) {
            $days = $request->request->get('max_days');
            $days = \is_string($days) && 1 === preg_match('/^[1-7]$/', $days) ? (int) $days : null;
            $error = $this->precheck($request, $account, $admin, 'settings_secure_send', 'secure_send_settings')
                ?? (null === $days ? 'settings.secure_send.error.days' : null);
            if (null === $error && null !== $days) {
                $changed = $this->sends->changeSettings($tenant, '1' === $request->request->get('enabled'), $days, self::actor($account));
                $this->addFlash('success', $changed ? 'settings.sign_in.saved' : 'settings.sign_in.unchanged');

                return $this->redirectToRoute('settings_secure_send', status: Response::HTTP_SEE_OTHER);
            }
        }

        return $this->noStore($this->render('settings/secure_send.html.twig', [
            'tenant' => $tenant,
            'error' => $error,
            'step_up_needed' => !$this->stepUp->isRecent($request->getSession(), $account->accountId),
        ], new Response(status: null === $error ? Response::HTTP_OK : Response::HTTP_UNPROCESSABLE_ENTITY)));
    }
}
