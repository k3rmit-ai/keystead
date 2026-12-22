<?php

declare(strict_types=1);

namespace Keystead\Identity\Http;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Audit\Actor;
use Keystead\Audit\ActorType;
use Keystead\Audit\AuditTrail;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Security\AuthenticatedAccount;
use Keystead\Identity\Session\SessionRegistry;
use Keystead\Identity\Session\SessionTracker;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\EventListener\AbstractSessionListener;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Http\Attribute\IsGranted;
use Symfony\Component\Uid\Uuid;

/**
 * The user's own signed-in sessions (ADR 0034, ASVS 7.5.2): device,
 * address and activity; end one or all others. Ending is audited.
 */
#[IsGranted('ROLE_TENANT_USER')]
final class SessionsController extends AbstractController
{
    public function __construct(
        private readonly EntityManagerInterface $entityManager,
        private readonly SessionRegistry $registry,
        private readonly SessionTracker $tracker,
        private readonly AuditTrail $trail,
    ) {
    }

    #[Route('/account/sessions', name: 'account_sessions', methods: ['GET'])]
    public function list(Request $request): Response
    {
        [$account, $user] = $this->user();
        $current = $this->tracker->currentRef($request);
        $sessions = array_map(static fn (array $row): array => $row + ['device' => self::device($row['user_agent']), 'current' => $row['id'] === $current], $this->registry->active($user));

        $response = $this->render('account/sessions.html.twig', ['sessions' => $sessions]);
        $response->headers->set('Cache-Control', 'no-store, private');
        $response->headers->set(AbstractSessionListener::NO_AUTO_CACHE_CONTROL_HEADER, 'true');

        return $response;
    }

    #[Route('/account/sessions/end', name: 'account_sessions_end', methods: ['POST'])]
    public function end(Request $request): Response
    {
        [$account, $user] = $this->user();
        $token = $request->request->get('_csrf_token');
        if (!$this->isCsrfTokenValid('account_sessions', \is_string($token) ? $token : null)) {
            $this->addFlash('error', 'sessions.error.expired');

            return $this->redirectToRoute('account_sessions', status: Response::HTTP_SEE_OTHER);
        }
        $current = $this->tracker->currentRef($request);
        $target = $request->request->get('session');
        $actor = Actor::of(ActorType::User, $account->accountId, $account->label);
        if ('others' === $target) {
            $ended = $this->registry->endAll($user, $current);
            $this->trail->recordTenantEvent('session.others_ended', $actor, ['count' => $ended], 'user', $user->id());
            $this->addFlash('success', 'sessions.others_ended');
        } elseif (\is_string($target) && Uuid::isValid($target) && $target !== $current && $this->registry->end($user, strtolower($target))) {
            $this->trail->recordTenantEvent('session.ended', $actor, ['entry' => strtolower($target)], 'user', $user->id());
            $this->addFlash('success', 'sessions.ended');
        }

        return $this->redirectToRoute('account_sessions', status: Response::HTTP_SEE_OTHER);
    }

    /**
     * A short description of the browser and system for people.
     */
    public static function device(string $userAgent): string
    {
        $browser = match (true) {
            str_contains($userAgent, 'Edg/') => 'Edge',
            str_contains($userAgent, 'Firefox/') => 'Firefox',
            str_contains($userAgent, 'Chrome/') || str_contains($userAgent, 'Chromium/') => 'Chrome',
            str_contains($userAgent, 'Safari/') => 'Safari',
            default => null,
        };
        $system = match (true) {
            str_contains($userAgent, 'Windows') => 'Windows',
            str_contains($userAgent, 'iPhone') || str_contains($userAgent, 'iPad') => 'iOS',
            str_contains($userAgent, 'Mac OS X') => 'macOS',
            str_contains($userAgent, 'Android') => 'Android',
            str_contains($userAgent, 'Linux') => 'Linux',
            default => null,
        };
        if (null === $browser && null === $system) {
            return '' === trim($userAgent) ? '?' : mb_substr($userAgent, 0, 60);
        }

        return trim(($browser ?? '?').' · '.($system ?? '?'));
    }

    /**
     * @return array{AuthenticatedAccount, TenantUser}
     */
    private function user(): array
    {
        $account = $this->getUser();
        $user = $account instanceof AuthenticatedAccount ? $this->entityManager->find(TenantUser::class, $account->accountId) : null;
        if (!$account instanceof AuthenticatedAccount || !$user instanceof TenantUser) {
            throw $this->createAccessDeniedException();
        }

        return [$account, $user];
    }
}
