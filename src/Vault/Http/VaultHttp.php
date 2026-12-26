<?php

declare(strict_types=1);

namespace Keystead\Vault\Http;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Security\AuthenticatedAccount;
use Keystead\Vault\Acl\PermissionMap;
use Keystead\Vault\Browse\Sidebar;
use Keystead\Vault\Browse\VaultBrowser;
use Keystead\Vault\Domain\Folder;
use Keystead\Vault\Domain\Item;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\EventListener\AbstractSessionListener;
use Symfony\Component\Uid\Uuid;

/**
 * Shared helpers of the vault pages: the signed-in tenant user, lookups
 * that answer 404 for unknown or malformed ids (objects of other tenants
 * are invisible through the tenant filter), CSRF checks and no-store
 * responses.
 *
 * Every vault page is sent with Cache-Control: no-store, and the layout
 * tells Turbo not to keep snapshots of it, so revealed secrets stay out of
 * caches and the back button.
 */
abstract class VaultHttp extends AbstractController
{
    public function __construct(
        protected readonly EntityManagerInterface $entityManager,
        protected readonly VaultBrowser $browser,
    ) {
    }

    protected function currentUser(): TenantUser
    {
        $account = $this->getUser();
        if (!$account instanceof AuthenticatedAccount || $account->isPlatformAdmin()) {
            throw $this->createAccessDeniedException();
        }
        $user = $this->entityManager->find(TenantUser::class, $account->accountId);
        if (!$user instanceof TenantUser || !$user->isActive()) {
            throw $this->createAccessDeniedException();
        }

        return $user;
    }

    /**
     * The vault sidebar for a page about $current (a folder, or the folder
     * of the item shown).
     */
    protected function sidebar(TenantUser $user, ?Folder $current, ?PermissionMap $map = null): Sidebar
    {
        return $this->browser->sidebar($user, $map ?? $this->browser->permissionsFor($user), $current);
    }

    protected function folderOr404(string $id): Folder
    {
        $folder = Uuid::isValid($id) ? $this->browser->findFolder(strtolower($id)) : null;

        return $folder ?? throw $this->createNotFoundException();
    }

    protected function itemOr404(string $id): Item
    {
        $item = Uuid::isValid($id) ? $this->browser->findItem(strtolower($id)) : null;

        return $item ?? throw $this->createNotFoundException();
    }

    protected function validCsrf(Request $request, string $id): bool
    {
        $token = $request->request->get('_csrf_token');

        return $this->isCsrfTokenValid($id, \is_string($token) ? $token : null);
    }

    /**
     * A single-line form field, cut to a sane length (the domain validates
     * the real limits).
     */
    protected static function field(Request $request, string $name, int $max = 4096): string
    {
        $value = $request->request->get($name);

        return \is_string($value) ? mb_substr($value, 0, $max) : '';
    }

    /**
     * A secret form field: kept exactly as typed, only line endings unified.
     */
    protected static function secretField(Request $request, string $name): string
    {
        $value = $request->request->get($name);

        return \is_string($value) ? str_replace("\r\n", "\n", substr($value, 0, 70000)) : '';
    }

    protected function noStore(Response $response): Response
    {
        $response->headers->set('Cache-Control', 'no-store, private');
        // Keep it: the session listener would otherwise replace it.
        $response->headers->set(AbstractSessionListener::NO_AUTO_CACHE_CONTROL_HEADER, 'true');

        return $response;
    }

    /**
     * @param array<string, mixed> $parameters
     */
    protected function page(string $template, array $parameters = [], int $status = Response::HTTP_OK): Response
    {
        return $this->noStore($this->render($template, $parameters, new Response(status: $status)));
    }
}
