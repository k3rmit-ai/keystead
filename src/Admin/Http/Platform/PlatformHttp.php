<?php

declare(strict_types=1);

namespace Keystead\Admin\Http\Platform;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Audit\Actor;
use Keystead\Audit\ActorType;
use Keystead\Identity\Account\PlatformAdmin;
use Keystead\Identity\Security\AuthenticatedAccount;
use Keystead\Identity\Security\StepUp;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\EventListener\AbstractSessionListener;

/**
 * Shared helpers of the platform administration pages: the signed-in
 * platform administrator, CSRF plus a fresh second-factor confirmation for
 * every change (StepUp), and no-store responses.
 */
abstract class PlatformHttp extends AbstractController
{
    public function __construct(
        protected readonly EntityManagerInterface $entityManager,
        protected readonly StepUp $stepUp,
    ) {
    }

    /**
     * @return array{AuthenticatedAccount, PlatformAdmin}
     */
    protected function administrator(): array
    {
        $account = $this->getUser();
        if (!$account instanceof AuthenticatedAccount || !$account->isPlatformAdmin()) {
            throw $this->createAccessDeniedException();
        }
        $admin = $this->entityManager->find(PlatformAdmin::class, $account->accountId);
        if (!$admin instanceof PlatformAdmin || !$admin->isActive()) {
            throw $this->createAccessDeniedException();
        }

        return [$account, $admin];
    }

    protected static function actor(AuthenticatedAccount $account): Actor
    {
        return Actor::of(ActorType::PlatformAdmin, $account->accountId, $account->label);
    }

    /**
     * CSRF first, then the second-factor confirmation; null when both pass,
     * otherwise the translation key of the error. $fresh: a code is needed
     * even within the confirmation window.
     */
    protected function precheck(Request $request, AuthenticatedAccount $account, PlatformAdmin $admin, string $csrfId, string $purpose, bool $fresh = false): ?string
    {
        $token = $request->request->get('_csrf_token');
        if (!$this->isCsrfTokenValid($csrfId, \is_string($token) ? $token : null)) {
            return 'platform.error.expired';
        }
        $code = $request->request->get('code');
        $confirmed = $this->stepUp->confirm($admin, \is_string($code) ? $code : '', self::actor($account), $purpose, $request->getSession(), $fresh);

        return 'ok' === $confirmed ? null : 'settings.sign_in.error.code_'.$confirmed;
    }

    protected function stepUpNeeded(Request $request, AuthenticatedAccount $account): bool
    {
        return !$this->stepUp->isRecent($request->getSession(), $account->accountId);
    }

    protected static function field(Request $request, string $name, int $max): string
    {
        $value = $request->request->get($name);

        return \is_string($value) ? mb_substr(trim($value), 0, $max) : '';
    }

    /**
     * @param array<string, mixed> $parameters
     */
    protected function page(string $template, array $parameters, int $status = Response::HTTP_OK): Response
    {
        $response = $this->render($template, $parameters, new Response(status: $status));
        $response->headers->set('Cache-Control', 'no-store, private');
        $response->headers->set(AbstractSessionListener::NO_AUTO_CACHE_CONTROL_HEADER, 'true');

        return $response;
    }
}
