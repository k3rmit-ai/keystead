<?php

declare(strict_types=1);

namespace Keystead\Vault\Http;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Access\Permission;
use Keystead\Identity\Account\TenantUser;
use Keystead\Vault\Browse\VaultBrowser;
use Keystead\Vault\Domain\Item;
use Keystead\Vault\Domain\ItemType;
use Keystead\Vault\Domain\ItemVersion;
use Keystead\Vault\ItemMarks;
use Keystead\Vault\NoAccess;
use Keystead\Vault\Policy\PasswordPolicies;
use Keystead\Vault\Policy\PolicyViolation;
use Keystead\Vault\RuleViolation;
use Keystead\Vault\Vault;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\HttpFoundation\File\UploadedFile;
use Symfony\Component\HttpFoundation\HeaderUtils;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\EventListener\AbstractSessionListener;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Http\Attribute\IsGranted;
use Symfony\Component\Uid\Uuid;

/**
 * Items: create, show, reveal secrets, edit, delete, history.
 *
 * Secrets are revealed only on an explicit POST (audited by the vault);
 * the item page itself shows them masked. Items the user may not read
 * answer 404, so their existence stays hidden; actions on a readable item
 * that need more answer 403.
 */
#[IsGranted('ROLE_TENANT_USER')]
final class ItemController extends VaultHttp
{
    public function __construct(
        EntityManagerInterface $entityManager,
        VaultBrowser $browser,
        private readonly Vault $vault,
        #[Autowire(service: 'limiter.keystead_reveal')]
        private readonly RateLimiterFactoryInterface $revealLimiter,
        private readonly ItemMarks $marks,
        private readonly PasswordPolicies $policies,
    ) {
        parent::__construct($entityManager, $browser);
    }

    #[Route('/vault/folders/{id}/items/new/{type}', name: 'vault_item_new', requirements: ['type' => 'login|note|card|bank|ssh_key|api_key|server|database|wifi|license|identity'], methods: ['GET', 'POST'])]
    public function create(Request $request, string $id, string $type): Response
    {
        $user = $this->currentUser();
        $folder = $this->folderOr404($id);
        if (!$this->browser->isVisible($folder, $user)) {
            throw $this->createNotFoundException();
        }
        if (!$this->browser->folderPermission($folder, $user)->atLeast(Permission::Write)) {
            throw $this->createAccessDeniedException();
        }
        $itemType = ItemType::from($type);
        $form = ItemForm::empty($itemType);
        $error = null;
        $violation = null;
        if ($request->isMethod('POST')) {
            $form = ItemForm::fromRequest($request, $itemType);
            if (!$this->validCsrf($request, 'vault_item')) {
                $error = 'vault.error.expired';
            } elseif ($form->isValid()) {
                try {
                    $item = $this->vault->createItem($folder, $itemType, $form->metadata(), $form->secretFields(), $user, self::policyConfirmed($request));
                    $this->addFlash('success', 'vault.item.created');

                    return $this->redirectToRoute('vault_item', ['id' => $item->id()], Response::HTTP_SEE_OTHER);
                } catch (NoAccess) {
                    throw $this->createAccessDeniedException();
                } catch (RuleViolation) {
                    throw $this->createNotFoundException();
                } catch (PolicyViolation $e) {
                    $violation = $e;
                }
            }
        }
        $invalid = null !== $error || null !== $violation || !$form->isValid();

        return $this->page('vault/item_form.html.twig', [
            'form' => $form,
            'folder' => $folder,
            'item' => null,
            'sidebar' => $this->sidebar($user, $folder),
            'error' => $error,
            'policy' => $this->policies->effective($folder),
            'violation' => $violation,
        ], $request->isMethod('POST') && $invalid ? Response::HTTP_UNPROCESSABLE_ENTITY : Response::HTTP_OK);
    }

    #[Route('/vault/items/{id}', name: 'vault_item', methods: ['GET'])]
    public function show(string $id): Response
    {
        $user = $this->currentUser();
        [$item, $permission] = $this->readable($id, $user);

        return $this->page('vault/item.html.twig', $this->itemParameters($item, $permission) + [
            'sidebar' => $this->sidebar($user, $item->folder()),
            'favorite' => $this->marks->isFavorite($user, $item),
            'attachments' => $this->vault->attachments($item, $user),
            'attachment_usage' => $this->vault->attachmentUsage(),
            'max_attachments' => Vault::MAX_ATTACHMENTS,
        ]);
    }

    #[Route('/vault/items/{id}/reveal', name: 'vault_item_reveal', methods: ['POST'])]
    public function reveal(Request $request, string $id): Response
    {
        $user = $this->currentUser();
        [$item] = $this->readable($id, $user);
        $requested = $request->request->get('version');
        $version = \is_string($requested) && ctype_digit($requested) && \strlen($requested) < 10 ? (int) $requested : $item->currentVersion();
        // The Turbo frame the answer replaces: the item page or a history row.
        $frame = self::field($request, 'frame', 20);
        $frameId = 1 === preg_match('/^secrets(-v[0-9]{1,9})?$/D', $frame) ? $frame : 'secrets';
        $refused = null;
        if (!$this->validCsrf($request, 'vault_reveal')) {
            $refused = ['vault.error.expired', Response::HTTP_UNPROCESSABLE_ENTITY];
        } elseif (!$this->mayReveal($user)) {
            $refused = ['vault.error.throttled', Response::HTTP_TOO_MANY_REQUESTS];
        }
        if (null !== $refused) {
            return $this->page('vault/reveal.html.twig', ['item' => $item, 'version' => $version, 'frame_id' => $frameId, 'fields' => [], 'error' => $refused[0]], $refused[1]);
        }
        try {
            $secrets = $this->vault->reveal($item, $user, $version);
        } catch (NoAccess) {
            throw $this->createAccessDeniedException();
        } catch (RuleViolation) {
            throw $this->createNotFoundException();
        }
        if ($version === $item->currentVersion()) {
            $this->marks->touch($user, $item);
        }

        return $this->page('vault/reveal.html.twig', [
            'item' => $item,
            'version' => $version,
            'fields' => RevealedFields::of($secrets, $item->type()->template()),
            'frame_id' => $frameId,
            'error' => null,
        ]);
    }

    #[Route('/vault/items/{id}/edit', name: 'vault_item_edit', methods: ['GET', 'POST'])]
    public function edit(Request $request, string $id): Response
    {
        $user = $this->currentUser();
        [$item, $permission] = $this->readable($id, $user);
        if (!$permission->atLeast(Permission::Write)) {
            throw $this->createAccessDeniedException();
        }
        $error = null;
        $violation = null;
        $form = ItemForm::empty($item->type());
        try {
            if ($request->isMethod('POST')) {
                $form = ItemForm::fromRequest($request, $item->type());
                if (!$this->validCsrf($request, 'vault_item')) {
                    $error = 'vault.error.expired';
                } elseif (!ctype_digit($expected = self::field($request, 'version', 9)) || (int) $expected !== $item->currentVersion()) {
                    $error = 'vault.item.error.changed';
                } elseif ($form->isValid()) {
                    // Secrets first: the version check under the item lock
                    // refuses a stale form before anything is changed. Fields
                    // the form does not show are kept.
                    $this->vault->saveSecretsIfChanged($item, $form->secretFields(), $user, $form->secretNames(), (int) $expected, self::policyConfirmed($request));
                    if (!$form->sameMetadataAs($item->metadata())) {
                        $this->vault->describe($item, $form->metadata(), $user);
                    }
                    $this->addFlash('success', 'vault.item.saved');

                    return $this->redirectToRoute('vault_item', ['id' => $item->id()], Response::HTTP_SEE_OTHER);
                }
            } else {
                // Editing shows the current secrets: an audited reveal.
                if (!$this->mayReveal($user)) {
                    $this->addFlash('error', 'vault.error.throttled');

                    return $this->redirectToRoute('vault_item', ['id' => $item->id()]);
                }
                $form = ItemForm::fromItem($item, $this->vault->reveal($item, $user));
            }
        } catch (NoAccess) {
            throw $this->createAccessDeniedException();
        } catch (RuleViolation $e) {
            if (RuleViolation::CHANGED !== $e->reason) {
                throw $this->createNotFoundException();
            }
            $error = 'vault.item.error.changed';
        } catch (PolicyViolation $e) {
            $violation = $e;
        }

        return $this->page('vault/item_form.html.twig', [
            'form' => $form,
            'folder' => $item->folder(),
            'item' => $item,
            'sidebar' => $this->sidebar($user, $item->folder()),
            'error' => $error,
            'policy' => $this->policies->effective($item->folder()),
            'violation' => $violation,
        ], $request->isMethod('POST') ? Response::HTTP_UNPROCESSABLE_ENTITY : Response::HTTP_OK);
    }

    private static function policyConfirmed(Request $request): bool
    {
        return '1' === $request->request->get('policy_confirmed');
    }

    #[Route('/vault/items/{id}/delete', name: 'vault_item_delete', methods: ['POST'])]
    public function delete(Request $request, string $id): Response
    {
        $user = $this->currentUser();
        [$item] = $this->readable($id, $user);
        $folder = $item->folder();
        if (!$this->validCsrf($request, 'vault_item')) {
            $this->addFlash('error', 'vault.error.expired');

            return $this->redirectToRoute('vault_item', ['id' => $item->id()], Response::HTTP_SEE_OTHER);
        }
        try {
            $this->vault->delete($item, $user);
        } catch (NoAccess) {
            throw $this->createAccessDeniedException();
        }
        $this->addFlash('success', 'vault.item.deleted');

        return $this->redirectToRoute('vault_folder', ['id' => $folder->id()], Response::HTTP_SEE_OTHER);
    }

    #[Route('/vault/items/{id}/history', name: 'vault_item_history', methods: ['GET'])]
    public function history(string $id): Response
    {
        $user = $this->currentUser();
        [$item, $permission] = $this->readable($id, $user);
        try {
            $versions = $this->vault->history($item, $user);
        } catch (NoAccess) {
            throw $this->createAccessDeniedException();
        }
        $authors = [];
        foreach ($versions as $version) {
            $authors[$version->authorId()] ??= $this->authorName($version);
        }

        return $this->page('vault/history.html.twig', [
            'item' => $item,
            'versions' => $versions,
            'authors' => $authors,
            'sidebar' => $this->sidebar($user, $item->folder()),
            'ancestors' => [...$this->browser->ancestors($item->folder()), $item->folder()],
            'may_write' => $permission->atLeast(Permission::Write),
        ]);
    }

    #[Route('/vault/items/{id}/history/{version}/restore', name: 'vault_item_restore', requirements: ['version' => '[0-9]{1,9}'], methods: ['POST'])]
    public function restore(Request $request, string $id, int $version): Response
    {
        $user = $this->currentUser();
        [$item, $permission] = $this->readable($id, $user);
        if (!$permission->atLeast(Permission::Write)) {
            throw $this->createAccessDeniedException();
        }
        if (!$this->validCsrf($request, 'vault_item')) {
            $this->addFlash('error', 'vault.error.expired');

            return $this->redirectToRoute('vault_item_history', ['id' => $item->id()], Response::HTTP_SEE_OTHER);
        }
        $expected = self::field($request, 'current', 9);
        try {
            if (!ctype_digit($expected)) {
                throw new RuleViolation(RuleViolation::CHANGED, 'No expected version.');
            }
            $this->vault->restoreVersion($item, $version, $user, (int) $expected);
        } catch (NoAccess) {
            throw $this->createAccessDeniedException();
        } catch (RuleViolation $e) {
            if (RuleViolation::CHANGED !== $e->reason) {
                throw $this->createNotFoundException();
            }
            $this->addFlash('error', 'vault.item.error.changed');

            return $this->redirectToRoute('vault_item_history', ['id' => $item->id()], Response::HTTP_SEE_OTHER);
        }
        $this->addFlash('success', 'vault.history.restored');

        return $this->redirectToRoute('vault_item', ['id' => $item->id()], Response::HTTP_SEE_OTHER);
    }

    #[Route('/vault/items/{id}/attachments', name: 'vault_attachment_add', methods: ['POST'])]
    public function addAttachment(Request $request, string $id): Response
    {
        $user = $this->currentUser();
        [$item, $permission] = $this->readable($id, $user);
        if (!$permission->atLeast(Permission::Write)) {
            throw $this->createAccessDeniedException();
        }
        $file = $request->files->get('file');
        if (!$this->validCsrf($request, 'vault_attachment')) {
            $this->addFlash('error', 'vault.error.expired');
        } elseif (!$file instanceof UploadedFile || !$file->isValid()) {
            $this->addFlash('error', $file instanceof UploadedFile && \in_array($file->getError(), [\UPLOAD_ERR_INI_SIZE, \UPLOAD_ERR_FORM_SIZE], true) ? 'vault.attachment.error.too_large' : 'vault.attachment.error.upload');
        } elseif ($file->getSize() > $this->vault->attachmentUsage()['max_file']) {
            // Refused before the file is read into memory.
            $this->addFlash('error', 'vault.attachment.error.too_large');
        } else {
            $content = file_get_contents($file->getPathname());
            try {
                if (false === $content) {
                    throw new \RuntimeException('The upload cannot be read.');
                }
                $this->vault->addAttachment($item, $file->getClientOriginalName(), $content, $user);
                $this->addFlash('success', 'vault.attachment.added');
            } catch (NoAccess) {
                throw $this->createAccessDeniedException();
            } catch (RuleViolation $e) {
                $this->addFlash('error', match ($e->reason) {
                    RuleViolation::TOO_LARGE => 'vault.attachment.error.too_large',
                    RuleViolation::TOO_MANY => 'vault.attachment.error.too_many',
                    RuleViolation::QUOTA => 'vault.attachment.error.quota',
                    RuleViolation::INFECTED => 'vault.attachment.error.infected',
                    RuleViolation::SCANNER_UNAVAILABLE => 'vault.attachment.error.scanner_unavailable',
                    default => 'vault.attachment.error.upload',
                });
            }
        }

        return $this->redirectToRoute('vault_item', ['id' => $item->id()], Response::HTTP_SEE_OTHER);
    }

    #[Route('/vault/items/{id}/attachments/{attachment}/download', name: 'vault_attachment_download', methods: ['POST'])]
    public function downloadAttachment(Request $request, string $id, string $attachment): Response
    {
        $user = $this->currentUser();
        [$item] = $this->readable($id, $user);
        if (!Uuid::isValid($attachment)) {
            throw $this->createNotFoundException();
        }
        if (!$this->validCsrf($request, 'vault_attachment')) {
            $this->addFlash('error', 'vault.error.expired');

            return $this->redirectToRoute('vault_item', ['id' => $item->id()], Response::HTTP_SEE_OTHER);
        }
        if (!$this->mayReveal($user)) {
            $this->addFlash('error', 'vault.error.throttled');

            return $this->redirectToRoute('vault_item', ['id' => $item->id()], Response::HTTP_SEE_OTHER);
        }
        try {
            $file = $this->vault->openAttachment($item, strtolower($attachment), $user);
        } catch (NoAccess) {
            throw $this->createAccessDeniedException();
        } catch (RuleViolation) {
            throw $this->createNotFoundException();
        }
        $ascii = transliterator_transliterate('Any-Latin; Latin-ASCII', $file['name']);
        $fallback = trim((string) preg_replace('/[^A-Za-z0-9._-]+/', '_', \is_string($ascii) ? $ascii : ''), '._');
        $response = new Response($file['content'], Response::HTTP_OK, [
            // Never rendered in Keystead's origin (ADR 0032).
            'Content-Type' => 'application/octet-stream',
            'Content-Disposition' => HeaderUtils::makeDisposition(HeaderUtils::DISPOSITION_ATTACHMENT, $file['name'], '' === $fallback ? 'attachment' : $fallback),
            'Cache-Control' => 'no-store, private',
            'X-Content-Type-Options' => 'nosniff',
        ]);
        $response->headers->set(AbstractSessionListener::NO_AUTO_CACHE_CONTROL_HEADER, 'true');

        return $response;
    }

    #[Route('/vault/items/{id}/attachments/{attachment}/delete', name: 'vault_attachment_delete', methods: ['POST'])]
    public function deleteAttachment(Request $request, string $id, string $attachment): Response
    {
        $user = $this->currentUser();
        [$item] = $this->readable($id, $user);
        if (!Uuid::isValid($attachment)) {
            throw $this->createNotFoundException();
        }
        if (!$this->validCsrf($request, 'vault_attachment')) {
            $this->addFlash('error', 'vault.error.expired');
        } else {
            try {
                $this->vault->deleteAttachment($item, strtolower($attachment), $user);
                $this->addFlash('success', 'vault.attachment.deleted');
            } catch (NoAccess) {
                throw $this->createAccessDeniedException();
            } catch (RuleViolation) {
                throw $this->createNotFoundException();
            }
        }

        return $this->redirectToRoute('vault_item', ['id' => $item->id()], Response::HTTP_SEE_OTHER);
    }

    #[Route('/vault/items/{id}/favorite', name: 'vault_item_favorite', methods: ['POST'])]
    public function favorite(Request $request, string $id): Response
    {
        $user = $this->currentUser();
        [$item] = $this->readable($id, $user);
        if ($this->validCsrf($request, 'vault_item')) {
            $this->marks->setFavorite($user, $item, '1' === $request->request->get('favorite'));
        } else {
            $this->addFlash('error', 'vault.error.expired');
        }

        return $this->redirectToRoute('vault_item', ['id' => $item->id()], Response::HTTP_SEE_OTHER);
    }

    private function mayReveal(TenantUser $user): bool
    {
        return $this->revealLimiter->create($user->tenantId()->value.'/'.$user->id())->consume()->isAccepted();
    }

    /**
     * @return array{Item, Permission}
     */
    private function readable(string $id, TenantUser $user): array
    {
        $item = $this->itemOr404($id);
        $permission = $this->vault->permission($item, $user);
        if (!$permission->atLeast(Permission::Read)) {
            throw $this->createNotFoundException();
        }

        return [$item, $permission];
    }

    /**
     * @return array<string, mixed>
     */
    private function itemParameters(Item $item, Permission $permission): array
    {
        $url = $item->metadata()->trimmedUrl();

        return [
            'item' => $item,
            'ancestors' => [...$this->browser->ancestors($item->folder()), $item->folder()],
            'link' => 1 === preg_match('~^https?://~i', $url) ? $url : null,
            'may_write' => $permission->atLeast(Permission::Write),
            'may_manage' => $permission->atLeast(Permission::Manage),
            'shared' => null === $item->folder()->owner(),
        ];
    }

    private function authorName(ItemVersion $version): string
    {
        $author = $this->entityManager->find(TenantUser::class, $version->authorId());

        return $author instanceof TenantUser ? $author->username() : '—';
    }
}
