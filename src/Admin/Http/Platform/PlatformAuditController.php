<?php

declare(strict_types=1);

namespace Keystead\Admin\Http\Platform;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Audit\AuditChainVerifier;
use Keystead\Audit\AuditFilter;
use Keystead\Audit\AuditLog;
use Keystead\Identity\Security\StepUp;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Http\Attribute\IsGranted;

/**
 * The platform audit log for platform administrators: newest first,
 * filtered by action, actor and date, with a check of the hash chain.
 * Read-only; times are shown in UTC like they are stored.
 */
#[IsGranted('ROLE_PLATFORM_ADMIN')]
final class PlatformAuditController extends PlatformHttp
{
    public function __construct(
        EntityManagerInterface $entityManager,
        StepUp $stepUp,
        private readonly AuditLog $log,
        private readonly AuditChainVerifier $verifier,
        #[Autowire(service: 'limiter.keystead_audit_verify')]
        private readonly RateLimiterFactoryInterface $verifyLimiter,
    ) {
        parent::__construct($entityManager, $stepUp);
    }

    #[Route('/platform/audit', name: 'platform_audit', methods: ['GET'])]
    public function list(Request $request): Response
    {
        $this->administrator();
        $query = static fn (string $name, int $max = 100): string => mb_substr(trim($request->query->getString($name)), 0, $max);
        $filter = AuditFilter::fromQuery($query('action'), $query('actor'), $query('from', 10), $query('until', 10), new \DateTimeZone('UTC'));
        $before = $request->query->getInt('before');

        return $this->page('platform/audit.html.twig', [
            'page' => $this->log->platform($filter, $before > 0 ? $before : null),
            'filter' => $filter,
            'actions' => $this->log->platformActions(),
            'query' => ['action' => $query('action'), 'actor' => $query('actor'), 'from' => $query('from', 10), 'until' => $query('until', 10)],
        ]);
    }

    #[Route('/platform/audit/verify', name: 'platform_audit_verify', methods: ['POST'])]
    public function verify(Request $request): Response
    {
        $this->administrator();
        $token = $request->request->get('_csrf_token');
        if (!$this->isCsrfTokenValid('platform_audit_verify', \is_string($token) ? $token : null)) {
            $this->addFlash('error', 'platform.error.expired');
        } elseif (!$this->verifyLimiter->create('platform')->consume()->isAccepted()) {
            // Each check reads the whole chain: limited like a tenant's.
            $this->addFlash('error', 'settings.audit.throttled');
        } else {
            $result = $this->verifier->verifyPlatform();
            $this->addFlash($result->intact() ? 'success' : 'error', $result->intact() ? 'platform.audit.intact' : 'platform.audit.broken');
        }

        return $this->redirectToRoute('platform_audit', status: Response::HTTP_SEE_OTHER);
    }
}
