<?php

declare(strict_types=1);

namespace Keystead\Import\Http;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Access\Permission;
use Keystead\Crypto\DecryptionFailed;
use Keystead\Crypto\PasswordProtectedJson;
use Keystead\Identity\Account\TenantUser;
use Keystead\Import\ImportFormat;
use Keystead\Import\Planner;
use Keystead\Import\Source\ParsedFile;
use Keystead\Import\Source\UnreadableFile;
use Keystead\Import\StagedImport;
use Keystead\Import\Staging;
use Keystead\Vault\Browse\VaultBrowser;
use Keystead\Vault\Domain\Folder;
use Keystead\Vault\Http\VaultHttp;
use Keystead\Vault\NoAccess;
use Keystead\Vault\Policy\PasswordPolicies;
use Keystead\Vault\RuleViolation;
use Keystead\Vault\Vault;
use Psr\Log\LoggerInterface;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\HttpFoundation\File\UploadedFile;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Lock\LockFactory;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Http\Attribute\IsGranted;
use Symfony\Contracts\Translation\TranslatorInterface;

/**
 * Importing KeePass and Bitwarden exports into a folder (ADR 0027):
 * upload, preview (no secret values shown), confirm. The upload is read
 * and its temporary file deleted at once; until confirmed the parsed
 * entries are kept only encrypted (Staging). The import itself runs in one
 * transaction: every entry or none.
 *
 * Importing needs write on the folder; keeping the export's folder
 * structure needs manage, because it creates subfolders.
 */
#[IsGranted('ROLE_TENANT_USER')]
final class ImportController extends VaultHttp
{
    private const string CSRF = 'vault_import';

    /** Entries listed in the preview; errors are always listed in full. */
    private const int PREVIEW_ROWS = 200;

    public function __construct(
        EntityManagerInterface $entityManager,
        VaultBrowser $browser,
        private readonly Vault $vault,
        private readonly Planner $planner,
        private readonly Staging $staging,
        private readonly TranslatorInterface $translator,
        #[Autowire(service: 'limiter.keystead_import')]
        private readonly RateLimiterFactoryInterface $importLimiter,
        private readonly LockFactory $locks,
        private readonly LoggerInterface $logger,
        private readonly PasswordPolicies $policies,
    ) {
        parent::__construct($entityManager, $browser);
    }

    #[Route('/vault/folders/{id}/import', name: 'vault_import', methods: ['GET'])]
    public function form(string $id): Response
    {
        $user = $this->currentUser();
        $folder = $this->writableFolder($id, $user);

        return $this->formPage($folder, $user);
    }

    #[Route('/vault/folders/{id}/import', name: 'vault_import_preview', methods: ['POST'])]
    public function preview(Request $request, string $id): Response
    {
        $upload = $request->files->get('file');
        $path = $upload instanceof UploadedFile ? $upload->getPathname() : null;
        try {
            $user = $this->currentUser();
            $folder = $this->writableFolder($id, $user);
            // A body over post_max_size arrives empty: say so instead of "expired".
            if (0 === $request->request->count() && 0 === $request->files->count() && $request->server->getInt('CONTENT_LENGTH') > 0) {
                return $this->formPage($folder, $user, 'import.unreadable.too_large', Response::HTTP_UNPROCESSABLE_ENTITY);
            }
            if (!$this->validCsrf($request, self::CSRF)) {
                return $this->formPage($folder, $user, 'vault.error.expired', Response::HTTP_UNPROCESSABLE_ENTITY);
            }
            if (!$this->importLimiter->create($user->tenantId()->value.'/'.$user->id())->consume()->isAccepted()) {
                return $this->formPage($folder, $user, 'import.error.throttled', Response::HTTP_TOO_MANY_REQUESTS);
            }
            $format = ImportFormat::tryFrom(self::field($request, 'format', 32));
            if (null === $format) {
                return $this->formPage($folder, $user, 'import.error.format', Response::HTTP_UNPROCESSABLE_ENTITY);
            }
            if (!$upload instanceof UploadedFile || !$upload->isValid()) {
                $tooLarge = $upload instanceof UploadedFile && \in_array($upload->getError(), [\UPLOAD_ERR_INI_SIZE, \UPLOAD_ERR_FORM_SIZE], true);

                return $this->formPage($folder, $user, $tooLarge ? 'import.unreadable.too_large' : 'import.error.no_file', Response::HTTP_UNPROCESSABLE_ENTITY, $format);
            }
            if ($upload->getSize() > ImportFormat::MAX_BYTES) {
                return $this->formPage($folder, $user, 'import.unreadable.too_large', Response::HTTP_UNPROCESSABLE_ENTITY, $format);
            }
            if (!\in_array(strtolower(pathinfo($upload->getClientOriginalName(), \PATHINFO_EXTENSION)), $format->extensions(), true)) {
                return $this->formPage($folder, $user, 'import.unreadable.extension', Response::HTTP_UNPROCESSABLE_ENTITY, $format);
            }
            $content = (string) file_get_contents($upload->getPathname(), length: ImportFormat::MAX_BYTES + 1);
            self::remove($path);
            try {
                if (ImportFormat::BitwardenJson === $format) {
                    $content = $this->openPasswordProtected($content, (string) $request->request->get('file_password', ''));
                }
                $keepFolders = '1' === self::field($request, 'keep_folders', 1) && $this->mayManage($folder, $user);
                // Parsed by the worker, not by the web server (ADR 0045).
                $ticket = $this->staging->queue($format, $keepFolders, $content, $user, $folder);
            } catch (UnreadableFile $e) {
                return $this->formPage($folder, $user, 'import.unreadable.'.$e->reason, Response::HTTP_UNPROCESSABLE_ENTITY, $format);
            } finally {
                sodium_memzero($content);
            }

            return $this->waitingPage($folder, $ticket, 0);
        } finally {
            // Normally gone already; PHP would delete it at the end of the request anyway.
            self::remove($path);
        }
    }

    /**
     * Asked again by the waiting page (automatically, or with its button)
     * until the worker has parsed the upload.
     */
    #[Route('/vault/folders/{id}/import/ready', name: 'vault_import_ready', methods: ['POST'])]
    public function ready(Request $request, string $id): Response
    {
        $user = $this->currentUser();
        $folder = $this->writableFolder($id, $user);
        if (!$this->validCsrf($request, self::CSRF)) {
            return $this->formPage($folder, $user, 'vault.error.expired', Response::HTTP_UNPROCESSABLE_ENTITY);
        }
        $ticket = self::field($request, 'ticket', 200);
        $status = $this->staging->status($ticket, $user, $folder);
        if (null === $status) {
            return $this->formPage($folder, $user, 'import.error.expired', Response::HTTP_UNPROCESSABLE_ENTITY);
        }
        [$state, $reason, $age, $format] = $status;
        if (Staging::FAILED === $state) {
            $this->staging->discard();
            $key = \in_array($reason, ['failed', 'crashed', 'damaged'], true) ? 'import.error.parse_'.$reason : 'import.unreadable.'.$reason;

            return $this->formPage($folder, $user, $key, Response::HTTP_UNPROCESSABLE_ENTITY, $format);
        }
        $staged = Staging::READY === $state ? $this->staging->peek($ticket, $user, $folder) : null;
        if (null === $staged) {
            return $this->waitingPage($folder, $ticket, $age);
        }

        return $this->previewPage($folder, $user, $staged, $ticket);
    }

    #[Route('/vault/folders/{id}/import/confirm', name: 'vault_import_confirm', methods: ['POST'])]
    public function confirm(Request $request, string $id): Response
    {
        $user = $this->currentUser();
        $folder = $this->writableFolder($id, $user);
        $back = $this->redirectToRoute('vault_import', ['id' => $folder->id()], Response::HTTP_SEE_OTHER);
        if (!$this->validCsrf($request, self::CSRF)) {
            $this->addFlash('error', 'vault.error.expired');

            return $back;
        }
        // One import per tenant at a time: an import holds the tenant's
        // folder-tree lock, and two confirmations of one ticket must not
        // both pass Staging::take().
        $lock = $this->locks->createLock('keystead.import.'.$user->tenantId()->value, 300);
        if (!$lock->acquire()) {
            $this->addFlash('error', 'import.error.busy');

            return $back;
        }
        try {
            return $this->importStaged($request, $user, $folder, $back);
        } finally {
            $lock->release();
        }
    }

    private function importStaged(Request $request, TenantUser $user, Folder $folder, Response $back): Response
    {
        $staged = $this->staging->take(self::field($request, 'ticket', 200), $user, $folder);
        if (null === $staged) {
            $this->addFlash('error', 'import.error.expired');

            return $back;
        }
        $plan = $this->planner->plan($staged->file, $staged->keepFolders);
        if ($plan->hasErrors()) {
            $this->addFlash('error', 'import.error.blocked');

            return $back;
        }
        // Up to ParsedFile::MAX_ENTRIES items in one transaction: more than
        // the default 30 seconds on slow hardware.
        set_time_limit(120);
        try {
            $result = $this->vault->import($folder, $plan->items(), $user, [
                'format' => $staged->format->value,
                'skipped' => array_sum($plan->skipped),
            ]);
        } catch (NoAccess) {
            $this->addFlash('error', 'import.error.denied');

            return $back;
        } catch (RuleViolation $e) {
            $this->addFlash('error', RuleViolation::TOO_DEEP === $e->reason ? 'import.error.too_deep' : 'import.error.gone');

            return $back;
        } catch (\Throwable $e) {
            // Rolled back as a whole; logged without the entries.
            $this->logger->error('Import failed and was rolled back.', ['exception' => $e::class, 'tenant' => $user->tenantId()->value]);
            $this->addFlash('error', 'import.error.failed');

            return $back;
        }
        $this->addFlash('success', $this->translator->trans('import.done', ['items' => $result['items'], 'folders' => $result['folders']]));

        return $this->redirectToRoute('vault_folder', ['id' => $folder->id()], Response::HTTP_SEE_OTHER);
    }

    #[Route('/vault/folders/{id}/import/cancel', name: 'vault_import_cancel', methods: ['POST'])]
    public function cancel(Request $request, string $id): Response
    {
        $user = $this->currentUser();
        $folder = $this->writableFolder($id, $user);
        if ($this->validCsrf($request, self::CSRF)) {
            $this->staging->discard();
            $this->addFlash('success', 'import.cancelled');
        }

        return $this->redirectToRoute('vault_folder', ['id' => $folder->id()], Response::HTTP_SEE_OTHER);
    }

    private function writableFolder(string $id, TenantUser $user): Folder
    {
        $folder = $this->folderOr404($id);
        if (!$this->browser->isVisible($folder, $user)) {
            throw $this->createNotFoundException();
        }
        if (!$this->browser->folderPermission($folder, $user)->atLeast(Permission::Write)) {
            throw $this->createAccessDeniedException();
        }

        return $folder;
    }

    private function mayManage(Folder $folder, TenantUser $user): bool
    {
        return $this->browser->folderPermission($folder, $user)->atLeast(Permission::Manage);
    }

    private function formPage(Folder $folder, TenantUser $user, ?string $error = null, int $status = Response::HTTP_OK, ?ImportFormat $format = null): Response
    {
        return $this->page('vault/import.html.twig', [
            'folder' => $folder,
            'formats' => ImportFormat::cases(),
            'selected' => $format,
            'may_manage' => $this->mayManage($folder, $user),
            'max_megabytes' => intdiv(ImportFormat::MAX_BYTES, 1024 * 1024),
            'max_entries' => ParsedFile::MAX_ENTRIES,
            'error' => $error,
        ], $status);
    }

    private static function remove(?string $path): void
    {
        if (null !== $path && is_file($path)) {
            unlink($path);
        }
    }

    private function waitingPage(Folder $folder, string $ticket, int $age): Response
    {
        return $this->page('vault/import_waiting.html.twig', [
            'folder' => $folder,
            'ticket' => $ticket,
            'slow' => $age > 30,
        ], Response::HTTP_ACCEPTED);
    }

    private function previewPage(Folder $folder, TenantUser $user, StagedImport $staged, string $ticket): Response
    {
        $plan = $this->planner->plan($staged->file, $staged->keepFolders);
        // Imports are never refused for the policy (ADR 0039), only reported.
        $rules = $this->policies->effective($folder);
        $breaking = 0;
        foreach (null === $rules ? [] : $staged->file->entries as $entry) {
            if (null !== $rules && '' !== $entry->password() && [] !== $rules->problems($entry->password())) {
                ++$breaking;
            }
        }

        return $this->page('vault/import_preview.html.twig', [
            'folder' => $folder,
            'format' => $staged->format,
            'keep_folders' => $staged->keepFolders,
            'plan' => $plan,
            'rows' => \array_slice($plan->entries, 0, self::PREVIEW_ROWS),
            'ticket' => $plan->hasErrors() ? null : $ticket,
            'lifetime_minutes' => intdiv(Staging::LIFETIME, 60),
            'policy_breaking' => $breaking,
        ], $plan->hasErrors() ? Response::HTTP_UNPROCESSABLE_ENTITY : Response::HTTP_OK);
    }

    /**
     * A password-protected Bitwarden export (ADR 0044) is decrypted with the
     * password the user typed; anything else passes unchanged.
     *
     * @throws UnreadableFile
     */
    private function openPasswordProtected(#[\SensitiveParameter] string $content, #[\SensitiveParameter] string $password): string
    {
        if (!str_contains($content, '"passwordProtected"')) {
            return $content;
        }
        try {
            $document = json_decode($content, true, 4, \JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            throw new UnreadableFile(UnreadableFile::MALFORMED);
        }
        if (!PasswordProtectedJson::isPasswordProtected($document) || !\is_array($document)) {
            return $content;
        }
        if ('' === $password) {
            throw new UnreadableFile(UnreadableFile::PASSWORD_NEEDED);
        }
        try {
            return PasswordProtectedJson::decrypt($document, $password);
        } catch (DecryptionFailed) {
            throw new UnreadableFile(UnreadableFile::PASSWORD_WRONG);
        } catch (\InvalidArgumentException $e) {
            throw new UnreadableFile(str_contains($e->getMessage(), 'PBKDF2') ? UnreadableFile::ARGON2 : UnreadableFile::MALFORMED);
        }
    }
}
