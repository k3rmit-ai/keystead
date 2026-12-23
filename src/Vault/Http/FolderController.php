<?php

declare(strict_types=1);

namespace Keystead\Vault\Http;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Access\AccessControlService;
use Keystead\Access\Permission;
use Keystead\Vault\Browse\Onboarding;
use Keystead\Vault\Browse\VaultBrowser;
use Keystead\Vault\NoAccess;
use Keystead\Vault\RuleViolation;
use Keystead\Vault\Vault;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Http\Attribute\IsGranted;

/**
 * Browsing folders, creating and deleting them.
 */
#[IsGranted('ROLE_TENANT_USER')]
final class FolderController extends VaultHttp
{
    public function __construct(
        EntityManagerInterface $entityManager,
        VaultBrowser $browser,
        private readonly Vault $vault,
        private readonly AccessControlService $access,
        private readonly Onboarding $onboarding,
    ) {
        parent::__construct($entityManager, $browser);
    }

    #[Route('/vault', name: 'vault', methods: ['GET'])]
    public function index(): Response
    {
        return $this->redirectToRoute('vault_folder', ['id' => $this->vault->personalRoot($this->currentUser())->id()]);
    }

    /**
     * New item or import in the user's own folder (command palette).
     */
    #[Route('/vault/start/{action}', name: 'vault_start', requirements: ['action' => 'login|note|import'], methods: ['GET'])]
    public function start(string $action): Response
    {
        $root = $this->vault->personalRoot($this->currentUser())->id();

        return 'import' === $action
            ? $this->redirectToRoute('vault_import', ['id' => $root])
            : $this->redirectToRoute('vault_item_new', ['id' => $root, 'type' => $action]);
    }

    #[Route('/vault/folders/{id}', name: 'vault_folder', methods: ['GET'])]
    public function show(string $id): Response
    {
        $user = $this->currentUser();
        $folder = $this->folderOr404($id);
        // One permission snapshot for the whole page.
        $map = $this->browser->permissionsFor($user);
        if (!$this->browser->isVisible($folder, $user, $map)) {
            throw $this->createNotFoundException();
        }

        $permission = $this->browser->folderPermission($folder, $user, $map);

        return $this->page('vault/folder.html.twig', [
            'roots' => $this->browser->roots($user, $map),
            'marked' => $this->browser->marked($user, $map),
            'folder' => $folder,
            'ancestors' => $this->browser->ancestors($folder),
            'subfolders' => $this->browser->subfolders($folder, $user, $map),
            'items' => $this->browser->items($folder, $user, $map),
            // Offered actions only; the vault checks every one again.
            'may_write' => $permission->atLeast(Permission::Write),
            'may_manage' => $permission->atLeast(Permission::Manage),
            'shared' => null === $folder->owner(),
            'may_create_top' => $this->access->mayCreateTopLevelFolder($user),
            'onboarding' => $folder->isPersonalRoot() && $folder->owner()?->id() === $user->id() ? $this->onboarding->steps($user, $folder) : null,
        ]);
    }

    #[Route('/vault/onboarding/dismiss', name: 'vault_onboarding_dismiss', methods: ['POST'])]
    public function dismissOnboarding(Request $request): Response
    {
        $user = $this->currentUser();
        if ($this->validCsrf($request, 'vault_onboarding')) {
            $this->onboarding->dismiss($user);
        }

        return $this->redirectToRoute('vault', status: Response::HTTP_SEE_OTHER);
    }

    #[Route('/vault/folders', name: 'vault_folder_create', methods: ['POST'])]
    public function create(Request $request): Response
    {
        $user = $this->currentUser();
        $parentId = self::field($request, 'parent', 64);
        $parent = '' === $parentId ? null : $this->folderOr404($parentId);
        if (null !== $parent && !$this->browser->isVisible($parent, $user)) {
            throw $this->createNotFoundException();
        }
        $back = null === $parent
            ? $this->redirectToRoute('vault', status: Response::HTTP_SEE_OTHER)
            : $this->redirectToRoute('vault_folder', ['id' => $parent->id()], Response::HTTP_SEE_OTHER);
        if (!$this->validCsrf($request, 'vault_folder')) {
            $this->addFlash('error', 'vault.error.expired');

            return $back;
        }
        try {
            $folder = $this->vault->createFolder(self::field($request, 'name', 300), $parent, $user);
        } catch (NoAccess) {
            throw $this->createAccessDeniedException();
        } catch (RuleViolation $e) {
            $this->addFlash('error', 'vault.error.'.$e->reason);

            return $back;
        } catch (\InvalidArgumentException) {
            $this->addFlash('error', 'vault.error.folder_name');

            return $back;
        }
        $this->addFlash('success', 'vault.folder.created');

        return $this->redirectToRoute('vault_folder', ['id' => $folder->id()], Response::HTTP_SEE_OTHER);
    }

    #[Route('/vault/folders/{id}/delete', name: 'vault_folder_delete', methods: ['POST'])]
    public function delete(Request $request, string $id): Response
    {
        $user = $this->currentUser();
        $folder = $this->folderOr404($id);
        if (!$this->browser->isVisible($folder, $user)) {
            throw $this->createNotFoundException();
        }
        if (!$this->validCsrf($request, 'vault_folder')) {
            $this->addFlash('error', 'vault.error.expired');

            return $this->redirectToRoute('vault_folder', ['id' => $folder->id()], Response::HTTP_SEE_OTHER);
        }
        $parent = $this->vault->parentOf($folder);
        try {
            $this->vault->deleteFolder($folder, $user);
        } catch (NoAccess) {
            throw $this->createAccessDeniedException();
        } catch (RuleViolation $e) {
            $this->addFlash('error', 'vault.error.'.$e->reason);

            return $this->redirectToRoute('vault_folder', ['id' => $folder->id()], Response::HTTP_SEE_OTHER);
        }
        $this->addFlash('success', 'vault.folder.deleted');

        return null === $parent
            ? $this->redirectToRoute('vault', status: Response::HTTP_SEE_OTHER)
            : $this->redirectToRoute('vault_folder', ['id' => $parent->id()], Response::HTTP_SEE_OTHER);
    }
}
