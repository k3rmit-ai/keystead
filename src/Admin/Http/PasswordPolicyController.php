<?php

declare(strict_types=1);

namespace Keystead\Admin\Http;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Identity\Security\StepUp;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\TenantRepository;
use Keystead\Vault\Domain\Folder;
use Keystead\Vault\Domain\PasswordPolicy;
use Keystead\Vault\Domain\PolicyMode;
use Keystead\Vault\Domain\PolicyRules;
use Keystead\Vault\Policy\PasswordPolicies;
use Keystead\Vault\RuleViolation;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Http\Attribute\IsGranted;

/**
 * Tenant administrators set the password policy of the tenant and of
 * shared top-level folders (ADR 0039), with a second-factor confirmation
 * (StepUp).
 */
final class PasswordPolicyController extends TenantAdminHttp
{
    public function __construct(
        EntityManagerInterface $entityManager,
        TenantRepository $tenants,
        TenantContext $context,
        StepUp $stepUp,
        private readonly PasswordPolicies $policies,
    ) {
        parent::__construct($entityManager, $tenants, $context, $stepUp);
    }

    #[Route('/settings/password-policies', name: 'settings_password_policies', methods: ['GET', 'POST'])]
    #[IsGranted('ROLE_TENANT_ADMIN')]
    public function edit(Request $request): Response
    {
        [$account, $admin] = $this->administrator();
        $error = null;
        $errorScope = null;
        if ($request->isMethod('POST')) {
            $scope = $request->request->get('scope');
            $scope = \is_string($scope) ? $scope : '';
            $errorScope = $scope;
            $folder = PasswordPolicy::TENANT_SCOPE === $scope ? null : $this->sharedTopFolder($scope);
            $error = $this->precheck($request, $account, $admin, 'settings_password_policies', 'password_policy');
            if (null === $error && PasswordPolicy::TENANT_SCOPE !== $scope && null === $folder) {
                $error = 'settings.password_policies.error.folder';
            }
            if (null === $error) {
                if ('remove' === $request->request->get('action')) {
                    $this->policies->remove($folder, self::actor($account));
                    $this->addFlash('success', 'settings.password_policies.removed');

                    return $this->redirectToRoute('settings_password_policies', status: Response::HTTP_SEE_OTHER);
                }
                $rules = self::rules($request);
                if (null === $rules) {
                    $error = 'settings.password_policies.error.values';
                } else {
                    try {
                        $this->policies->set($folder, $rules, self::actor($account));
                        $this->addFlash('success', 'settings.sign_in.saved');

                        return $this->redirectToRoute('settings_password_policies', status: Response::HTTP_SEE_OTHER);
                    } catch (RuleViolation) {
                        $error = 'settings.password_policies.error.folder';
                    }
                }
            }
        }

        $folderPolicies = $this->policies->folderPolicies();
        $covered = array_map(static fn (PasswordPolicy $p): string => $p->folder()?->id() ?? '', $folderPolicies);

        return $this->noStore($this->render('settings/password_policies.html.twig', [
            'default' => $this->policies->default(),
            'folder_policies' => $folderPolicies,
            'free_folders' => array_values(array_filter($this->sharedTopFolders(), static fn (Folder $f): bool => !\in_array($f->id(), $covered, true))),
            'error' => $error,
            'error_scope' => $errorScope,
            'step_up_needed' => !$this->stepUp->isRecent($request->getSession(), $account->accountId),
            'min_length' => PasswordPolicy::MIN_LENGTH,
            'max_length' => PasswordPolicy::MAX_LENGTH,
            'max_age' => PasswordPolicy::MAX_AGE_DAYS,
        ], new Response(status: null === $error ? Response::HTTP_OK : Response::HTTP_UNPROCESSABLE_ENTITY)));
    }

    private static function rules(Request $request): ?PolicyRules
    {
        $length = $request->request->get('min_length');
        $age = $request->request->get('max_age_days');
        $mode = PolicyMode::tryFrom((string) $request->request->get('mode'));
        if (!\is_string($length) || 1 !== preg_match('/^[0-9]{1,3}$/', $length) || !\is_string($age) || 1 !== preg_match('/^[0-9]{0,4}$/', $age) || null === $mode) {
            return null;
        }
        try {
            return new PolicyRules(
                (int) $length,
                '1' === $request->request->get('lower'),
                '1' === $request->request->get('upper'),
                '1' === $request->request->get('digit'),
                '1' === $request->request->get('symbol'),
                '' === $age ? null : (int) $age,
                $mode,
            );
        } catch (\InvalidArgumentException) {
            return null;
        }
    }

    /**
     * @return list<Folder>
     */
    private function sharedTopFolders(): array
    {
        /** @var list<Folder> */
        return $this->entityManager->createQueryBuilder()
            ->select('f')->from(Folder::class, 'f')
            ->where('f.parentId IS NULL')->andWhere('f.owner IS NULL')
            ->orderBy('f.name', 'ASC')->setMaxResults(500)
            ->getQuery()->getResult();
    }

    private function sharedTopFolder(string $id): ?Folder
    {
        foreach ($this->sharedTopFolders() as $folder) {
            if ($folder->id() === $id && !$folder->isPersonalRoot()) {
                return $folder;
            }
        }

        return null;
    }
}
