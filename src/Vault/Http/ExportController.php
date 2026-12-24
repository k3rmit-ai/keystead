<?php

declare(strict_types=1);

namespace Keystead\Vault\Http;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Audit\Actor;
use Keystead\Audit\ActorType;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Security\AuthenticatedAccount;
use Keystead\Identity\Security\StepUp;
use Keystead\Vault\Export\ExportRefused;
use Keystead\Vault\Export\PersonalExport;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\HttpFoundation\HeaderUtils;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\EventListener\AbstractSessionListener;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Http\Attribute\IsGranted;

/**
 * My account → Export (ADR 0044): downloads the user's personal items.
 * Needs two-step verification (a current code, StepUp) and is limited to
 * a few exports per hour.
 */
#[IsGranted('ROLE_TENANT_USER')]
final class ExportController extends AbstractController
{
    public function __construct(
        private readonly EntityManagerInterface $entityManager,
        private readonly PersonalExport $export,
        private readonly StepUp $stepUp,
        #[Autowire(service: 'limiter.keystead_personal_export')]
        private readonly RateLimiterFactoryInterface $limiter,
    ) {
    }

    #[Route('/account/export', name: 'account_export', methods: ['GET', 'POST'])]
    public function export(Request $request): Response
    {
        [$account, $user] = $this->user();
        $error = null;
        $download = null;
        if ($request->isMethod('POST') && $user->hasSecondFactor()) {
            $token = $request->request->get('_csrf_token');
            $code = $request->request->get('code');
            $format = (string) $request->request->get('format', PersonalExport::ENCRYPTED);
            $password = (string) $request->request->get('password', '');
            $actor = Actor::of(ActorType::User, $account->accountId, $account->label);
            if (!$this->isCsrfTokenValid('account_export', \is_string($token) ? $token : null)) {
                $error = 'export.error.expired';
            } elseif ($password !== (string) $request->request->get('password_repeat', '') && PersonalExport::ENCRYPTED === $format) {
                $error = 'export.error.repeat';
            } else {
                $confirmed = $this->stepUp->confirm($user, \is_string($code) ? $code : '', $actor, 'personal_export', $request->getSession());
                if ('ok' !== $confirmed) {
                    $error = 'settings.sign_in.error.code_'.$confirmed;
                } elseif (!$this->limiter->create($user->id())->consume()->isAccepted()) {
                    $error = 'export.error.throttled';
                } else {
                    try {
                        $download = $this->export->export($user, $format, $password, $actor);
                    } catch (ExportRefused $e) {
                        $error = 'export.error.'.$e->reason;
                    }
                }
            }
            if (null !== $download) {
                [$name, $content] = $download;
                $response = new Response($content, Response::HTTP_OK, [
                    'Content-Type' => 'application/json; charset=utf-8',
                    'Content-Disposition' => HeaderUtils::makeDisposition(HeaderUtils::DISPOSITION_ATTACHMENT, $name),
                    'X-Content-Type-Options' => 'nosniff',
                ]);

                return self::noStore($response);
            }
        }

        return self::noStore($this->render('account/export.html.twig', [
            'has_second_factor' => $user->hasSecondFactor(),
            'plaintext_allowed' => $this->export->plaintextAllowed($user),
            'step_up_needed' => !$this->stepUp->isRecent($request->getSession(), $account->accountId),
            'error' => $error,
        ], new Response(status: null === $error ? Response::HTTP_OK : Response::HTTP_UNPROCESSABLE_ENTITY)));
    }

    private static function noStore(Response $response): Response
    {
        $response->headers->set('Cache-Control', 'no-store, private');
        $response->headers->set(AbstractSessionListener::NO_AUTO_CACHE_CONTROL_HEADER, 'true');

        return $response;
    }

    /**
     * @return array{AuthenticatedAccount, TenantUser}
     */
    private function user(): array
    {
        $account = $this->getUser();
        if (!$account instanceof AuthenticatedAccount || $account->isPlatformAdmin()) {
            throw $this->createAccessDeniedException();
        }
        $user = $this->entityManager->find(TenantUser::class, $account->accountId);
        if (!$user instanceof TenantUser) {
            throw $this->createAccessDeniedException();
        }

        return [$account, $user];
    }
}
