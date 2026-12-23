<?php

declare(strict_types=1);

namespace Keystead\Vault\Http;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Vault\Browse\VaultBrowser;
use Keystead\Vault\Health\HealthReport;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Http\Attribute\IsGranted;

/**
 * The user's password health overview (ADR 0040): weak, reused, old and
 * breached passwords among the items the user may read, and items whose
 * password should change. Only titles and links, never secrets.
 */
#[IsGranted('ROLE_TENANT_USER')]
final class HealthController extends VaultHttp
{
    public function __construct(EntityManagerInterface $entityManager, VaultBrowser $browser, private readonly HealthReport $report)
    {
        parent::__construct($entityManager, $browser);
    }

    #[Route('/vault/health', name: 'vault_health', methods: ['GET'])]
    public function __invoke(): Response
    {
        return $this->page('vault/health.html.twig', ['report' => $this->report->forUser($this->currentUser()), 'admin_view' => false]);
    }
}
