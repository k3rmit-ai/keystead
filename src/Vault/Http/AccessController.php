<?php

declare(strict_types=1);

namespace Keystead\Vault\Http;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Access\AccessControlService;
use Keystead\Access\Permission;
use Keystead\Identity\Account\Account;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Group\Group;
use Keystead\Identity\Group\Groups;
use Keystead\Identity\Principal\PrincipalType;
use Keystead\Tenancy\Domain\AdminVisibility;
use Keystead\Vault\Acl\AclPaths;
use Keystead\Vault\Browse\VaultBrowser;
use Keystead\Vault\Domain\Folder;
use Keystead\Vault\Domain\FolderAclEntry;
use Keystead\Vault\Domain\Item;
use Keystead\Vault\Domain\ItemAclEntry;
use Keystead\Vault\NoAccess;
use Keystead\Vault\RuleViolation;
use Keystead\Vault\Vault;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Http\Attribute\IsGranted;

/**
 * Access rules of a shared folder or item (needs manage there, ADR 0019).
 */
#[IsGranted('ROLE_TENANT_USER')]
final class AccessController extends VaultHttp
{
    /** Form value => level; "deny" stores Permission::None. */
    private const array LEVELS = ['read' => Permission::Read, 'write' => Permission::Write, 'manage' => Permission::Manage, 'deny' => Permission::None];

    public function __construct(
        EntityManagerInterface $entityManager,
        VaultBrowser $browser,
        private readonly Vault $vault,
        private readonly Groups $groups,
        private readonly AclPaths $paths,
        private readonly AccessControlService $access,
    ) {
        parent::__construct($entityManager, $browser);
    }

    #[Route('/vault/{kind}/{id}/access', name: 'vault_access', requirements: ['kind' => 'folders|items'], methods: ['GET', 'POST'])]
    public function __invoke(Request $request, string $kind, string $id): Response
    {
        $user = $this->currentUser();
        $target = $this->target($kind, $id, $user);
        $error = null;
        $values = ['principal_type' => 'user', 'principal' => '', 'level' => 'read'];

        if ($request->isMethod('POST')) {
            $values = [
                'principal_type' => 'group' === self::field($request, 'principal_type', 10) ? 'group' : 'user',
                'principal' => self::field($request, 'principal', 300),
                'level' => self::field($request, 'level', 10),
            ];
            if (!$this->validCsrf($request, 'vault_access')) {
                $error = 'vault.error.expired';
            } else {
                $principal = $this->principal($values['principal_type'], trim($values['principal']));
                $remove = 'remove' === $values['level'];
                $level = self::LEVELS[$values['level']] ?? null;
                if (null === $principal) {
                    $error = 'vault.access.error.unknown_principal';
                } elseif (!$remove && null === $level) {
                    $error = 'vault.access.error.level';
                } else {
                    try {
                        $this->vault->setAccess($target, $principal, $remove ? null : $level, $user);
                        $this->addFlash('success', 'vault.access.saved');

                        return $this->redirectToRoute('vault_access', ['kind' => $kind, 'id' => $target->id()], Response::HTTP_SEE_OTHER);
                    } catch (NoAccess) {
                        $error = 'vault.access.error.denied';
                    } catch (RuleViolation $e) {
                        $error = 'vault.error.'.$e->reason;
                    }
                }
            }
        }

        try {
            $rules = $this->vault->accessRules($target, $user);
        } catch (NoAccess) {
            throw $this->createAccessDeniedException();
        }

        return $this->page('vault/access.html.twig', [
            'kind' => $kind,
            'target' => $target,
            'sidebar' => $this->sidebar($user, $target instanceof Item ? $target->folder() : $target),
            'title' => $target instanceof Item ? $target->metadata()->title : $target->name(),
            'rules' => array_map(fn (FolderAclEntry|ItemAclEntry $rule): array => $this->describe($rule), $rules),
            'values' => $values,
            'error' => $error,
            'personal' => null !== ($target instanceof Item ? $target->folder() : $target)->owner(),
            'effective' => $this->effective($target),
            'admins_see_all' => AdminVisibility::Allow === $this->access->administratorVisibility(),
        ], null === $error ? Response::HTTP_OK : Response::HTTP_UNPROCESSABLE_ENTITY);
    }

    private function target(string $kind, string $id, TenantUser $user): Folder|Item
    {
        if ('items' === $kind) {
            $item = $this->itemOr404($id);
            if (!$this->vault->permission($item, $user)->atLeast(Permission::Read)) {
                throw $this->createNotFoundException();
            }

            return $item;
        }
        $folder = $this->folderOr404($id);
        if (!$this->browser->isVisible($folder, $user)) {
            throw $this->createNotFoundException();
        }

        return $folder;
    }

    private function principal(string $type, string $name): TenantUser|Group|null
    {
        if ('' === $name) {
            return null;
        }
        if ('group' === $type) {
            return $this->groups->find($name);
        }
        $user = $this->entityManager->getRepository(TenantUser::class)->findOneBy(['usernameCanonical' => Account::canonical($name)]);

        return $user instanceof TenantUser ? $user : null;
    }

    /**
     * @return array{type: string, name: string, level: string, form_level: string}
     */
    private function describe(FolderAclEntry|ItemAclEntry $rule): array
    {
        if (PrincipalType::Group === $rule->principalType()) {
            $name = $this->groups->get($rule->principalId())?->name() ?? '—';
        } else {
            $user = $this->entityManager->find(TenantUser::class, $rule->principalId());
            $name = $user instanceof TenantUser ? $user->username() : '—';
        }
        $level = Permission::None === $rule->level() ? 'deny' : $rule->level()->value;

        return ['type' => $rule->principalType()->value, 'name' => $name, 'level' => $level, 'form_level' => $level];
    }

    /**
     * Every rule from here up to the top, nearest first, and whether it
     * decides for its principal (the nearest rule of a principal wins, a
     * group's deny beats its allow on the same level, ADR 0019).
     *
     * @return list<array{type: string, name: string, level: string, where: string, here: bool, decides: bool}>
     */
    private function effective(Folder|Item $target): array
    {
        $levels = [];
        if ($target instanceof Item) {
            $levels[] = [$target->metadata()->title, true, $this->paths->itemEntries($target)];
            $folder = $target->folder();
        } else {
            $folder = $target;
        }
        for ($depth = 0; null !== $folder && $depth <= Vault::MAX_DEPTH; ++$depth) {
            $levels[] = [$folder->name(), $folder === $target, $this->paths->folderEntries($folder)];
            $parent = $folder->parentId();
            $folder = null === $parent ? null : $this->entityManager->find(Folder::class, $parent);
        }
        $decided = [];
        $rows = [];
        foreach ($levels as [$where, $here, $entries]) {
            $decidedHere = [];
            foreach ($entries as $entry) {
                $rule = $this->describe($entry);
                $key = $rule['type'].'/'.$entry->principalId();
                $decides = !isset($decided[$key]);
                $decidedHere[$key] = true;
                $rows[] = $rule + ['where' => $where, 'here' => $here, 'decides' => $decides];
            }
            $decided += $decidedHere;
        }

        return $rows;
    }
}
