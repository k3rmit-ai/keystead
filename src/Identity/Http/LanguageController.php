<?php

declare(strict_types=1);

namespace Keystead\Identity\Http;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Identity\Account\Account;
use Keystead\Identity\Account\PlatformAdmin;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Security\AuthenticatedAccount;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Http\Attribute\IsGranted;

/**
 * The display language under "My account": German, English, or the
 * browser's language (AccountLocale applies the choice).
 */
final class LanguageController extends AbstractController
{
    private const string AUTOMATIC = 'auto';

    public function __construct(
        private readonly EntityManagerInterface $entityManager,
    ) {
    }

    #[Route('/account/language', name: 'account_language', methods: ['GET', 'POST'])]
    #[IsGranted('ROLE_TENANT_USER')]
    public function tenant(Request $request): Response
    {
        $account = $this->getUser();
        $user = $account instanceof AuthenticatedAccount && !$account->isPlatformAdmin() ? $this->entityManager->find(TenantUser::class, $account->accountId) : null;
        if (!$user instanceof TenantUser) {
            throw $this->createAccessDeniedException();
        }

        return $this->handle($request, $user, 'account_language');
    }

    #[Route('/platform/account/language', name: 'platform_account_language', methods: ['GET', 'POST'])]
    #[IsGranted('ROLE_PLATFORM_ADMIN')]
    public function platform(Request $request): Response
    {
        $account = $this->getUser();
        $admin = $account instanceof AuthenticatedAccount && $account->isPlatformAdmin() ? $this->entityManager->find(PlatformAdmin::class, $account->accountId) : null;
        if (!$admin instanceof PlatformAdmin) {
            throw $this->createAccessDeniedException();
        }

        return $this->handle($request, $admin, 'platform_account_language');
    }

    private function handle(Request $request, Account $account, string $route): Response
    {
        $error = null;
        if ($request->isMethod('POST')) {
            $token = $request->request->get('_csrf_token');
            $choice = $request->request->get('locale');
            if (!$this->isCsrfTokenValid('account_language', \is_string($token) ? $token : null)) {
                $error = 'language.error.expired';
            } elseif (!\is_string($choice) || (self::AUTOMATIC !== $choice && !\in_array($choice, Account::LOCALES, true))) {
                $error = 'language.error.choice';
            } else {
                $account->chooseLocale(self::AUTOMATIC === $choice ? null : $choice);
                $this->entityManager->flush();
                $this->addFlash('success', 'language.saved');

                return $this->redirectToRoute($route, status: Response::HTTP_SEE_OTHER);
            }
        }

        return $this->render('account/language.html.twig', [
            'current' => $account->locale() ?? self::AUTOMATIC,
            'locales' => Account::LOCALES,
            'error' => $error,
            'platform' => $account instanceof PlatformAdmin,
        ], new Response(status: null === $error ? Response::HTTP_OK : Response::HTTP_UNPROCESSABLE_ENTITY));
    }
}
