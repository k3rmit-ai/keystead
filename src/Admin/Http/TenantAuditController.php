<?php

declare(strict_types=1);

namespace Keystead\Admin\Http;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Audit\AuditChainVerifier;
use Keystead\Audit\AuditCsv;
use Keystead\Audit\AuditFilter;
use Keystead\Audit\AuditLog;
use Keystead\Audit\AuditTrail;
use Keystead\Identity\Security\AuthenticatedAccount;
use Keystead\Identity\Security\StepUp;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\TenantRepository;
use Psr\Log\LoggerInterface;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\HttpFoundation\HeaderUtils;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpFoundation\StreamedResponse;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Http\Attribute\IsGranted;

/**
 * The tenant's audit log for its administrators (ADR 0030): newest first,
 * filtered by action, actor and date, a check of the hash chain, and a CSV
 * export of the filtered events that needs a fresh second-factor
 * confirmation and is itself audited. Only the tenant's own chain.
 */
#[IsGranted('ROLE_TENANT_ADMIN')]
final class TenantAuditController extends TenantAdminHttp
{
    /** Events per export; narrow the filter for more. */
    public const int EXPORT_MAX = 50_000;

    private const string CSRF = 'settings_audit';

    public function __construct(
        EntityManagerInterface $entityManager,
        TenantRepository $tenants,
        TenantContext $context,
        StepUp $stepUp,
        private readonly AuditLog $log,
        private readonly AuditChainVerifier $verifier,
        private readonly AuditTrail $trail,
        private readonly LoggerInterface $logger,
        #[Autowire(service: 'limiter.keystead_audit_export')]
        private readonly RateLimiterFactoryInterface $exportLimiter,
        #[Autowire(service: 'limiter.keystead_audit_verify')]
        private readonly RateLimiterFactoryInterface $verifyLimiter,
    ) {
        parent::__construct($entityManager, $tenants, $context, $stepUp);
    }

    #[Route('/settings/audit', name: 'settings_audit', methods: ['GET'])]
    public function list(Request $request): Response
    {
        [$account] = $this->administrator();

        return $this->listPage($request, $account, null);
    }

    #[Route('/settings/audit/verify', name: 'settings_audit_verify', methods: ['POST'])]
    public function verify(Request $request): Response
    {
        $this->administrator();
        $token = $request->request->get('_csrf_token');
        if (!$this->isCsrfTokenValid(self::CSRF, \is_string($token) ? $token : null)) {
            $this->addFlash('error', 'settings.users.error.expired');
        } elseif (!$this->verifyLimiter->create($this->context->current()->value)->consume()->isAccepted()) {
            $this->addFlash('error', 'settings.audit.throttled');
        } else {
            $result = $this->verifier->verifyTenant($this->context->current()->value);
            $this->addFlash($result->intact() ? 'success' : 'error', $result->intact() ? 'settings.audit.intact' : 'settings.audit.broken');
        }

        return $this->redirectToRoute('settings_audit', status: Response::HTTP_SEE_OTHER);
    }

    #[Route('/settings/audit/export', name: 'settings_audit_export', methods: ['POST'])]
    public function export(Request $request): Response
    {
        [$account, $admin] = $this->administrator();
        $query = self::query($request->request->all());
        // A code of its own: the export is the largest read of this area.
        $error = $this->precheck($request, $account, $admin, self::CSRF, 'audit_export', true);
        if (null === $error && !$this->exportLimiter->create($account->accountId)->consume()->isAccepted()) {
            $error = 'settings.audit.throttled';
        }
        if (null !== $error) {
            return $this->listPage($request, $account, $error, $query);
        }
        $filter = self::filter($query);
        $tenantId = $this->context->current()->value;
        $actor = self::actor($account);
        $applied = [
            'action' => $filter->action,
            'actor' => null === $filter->actor ? null : mb_substr($filter->actor, 0, 50),
            'from' => $filter->from?->format('Y-m-d'),
            'until' => $filter->until?->modify('-1 day')->format('Y-m-d'),
        ];
        $this->trail->recordTenantEvent('audit.exported', $actor, $applied);

        $log = $this->log;
        $trail = $this->trail;
        $logger = $this->logger;
        $response = new StreamedResponse(static function () use ($log, $trail, $logger, $actor, $applied, $filter, $tenantId): void {
            set_time_limit(300);
            $out = fopen('php://output', 'w');
            if (false === $out) {
                return;
            }
            $written = 0;
            $state = 'complete';
            try {
                AuditCsv::header($out);
                $before = null;
                do {
                    $page = $log->tenant($tenantId, $filter, $before, 1000);
                    foreach ($page->entries as $entry) {
                        if ($written >= self::EXPORT_MAX) {
                            $state = 'truncated';
                            break 2;
                        }
                        AuditCsv::entry($out, $entry);
                        ++$written;
                    }
                    fflush($out);
                    flush();
                    if (1 === connection_aborted()) {
                        $state = 'aborted';
                        break;
                    }
                    $before = $page->nextBefore;
                } while (null !== $before);
            } catch (\Throwable $e) {
                $state = 'failed';
                $logger->error('Audit export failed.', ['exception' => $e::class, 'tenant' => $tenantId]);
            } finally {
                AuditCsv::trailer($out, $written, $state);
                fclose($out);
                $trail->recordTenantEvent('audit.export_finished', $actor, [...$applied, 'rows' => $written, 'state' => $state]);
            }
        });
        $prefix = strtolower($this->tenant()->prefix()->value);
        $response->headers->set('Content-Type', 'text/csv; charset=UTF-8');
        $response->headers->set('Content-Disposition', HeaderUtils::makeDisposition(HeaderUtils::DISPOSITION_ATTACHMENT, \sprintf('keystead-audit-%s-%s.csv', preg_replace('/[^a-z0-9._-]/', '', $prefix), gmdate('Ymd-His'))));
        $response->headers->set('X-Content-Type-Options', 'nosniff');

        return $this->noStore($response);
    }

    /**
     * @param array{action: string, actor: string, from: string, until: string}|null $query the export's filter after a refused export
     */
    private function listPage(Request $request, AuthenticatedAccount $account, ?string $error, ?array $query = null): Response
    {
        $query ??= self::query($request->query->all());
        $before = $request->query->getInt('before');
        $tenantId = $this->context->current()->value;

        return $this->page('settings/audit.html.twig', [
            'page' => $this->log->tenant($tenantId, self::filter($query), $before > 0 ? $before : null),
            'actions' => $this->log->tenantActions($tenantId),
            'query' => $query,
            'export_max' => self::EXPORT_MAX,
            'error' => $error,
            'step_up_needed' => $this->stepUpNeeded($request, $account),
        ], null === $error ? Response::HTTP_OK : Response::HTTP_UNPROCESSABLE_ENTITY);
    }

    /**
     * @param array<array-key, mixed> $values query or form parameters
     *
     * @return array{action: string, actor: string, from: string, until: string}
     */
    private static function query(array $values): array
    {
        $get = static fn (string $name, int $max): string => \is_string($values[$name] ?? null) ? mb_substr(trim($values[$name]), 0, $max) : '';

        return ['action' => $get('action', 100), 'actor' => $get('actor', 100), 'from' => $get('from', 10), 'until' => $get('until', 10)];
    }

    /**
     * @param array{action: string, actor: string, from: string, until: string} $query
     */
    private static function filter(array $query): AuditFilter
    {
        return AuditFilter::fromQuery($query['action'], $query['actor'], $query['from'], $query['until'], new \DateTimeZone('UTC'));
    }
}
