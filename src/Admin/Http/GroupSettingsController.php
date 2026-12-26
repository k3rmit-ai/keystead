<?php

declare(strict_types=1);

namespace Keystead\Admin\Http;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Audit\ActorProvider;
use Keystead\Identity\Account\Account;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Group\Group;
use Keystead\Identity\Group\GroupExists;
use Keystead\Identity\Group\GroupInUse;
use Keystead\Identity\Group\GroupMembership;
use Keystead\Identity\Group\Groups;
use Keystead\Identity\Group\GroupSource;
use Keystead\Identity\Security\AuthenticatedAccount;
use Keystead\Identity\Security\StepUp;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\TenantRepository;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Http\Attribute\IsGranted;
use Symfony\Component\Uid\Uuid;

/**
 * Tenant administrators manage the tenant's local groups: create, rename,
 * describe, delete, add and remove members. Rights on folders and items
 * can be granted to groups, so every change needs a recent second-factor
 * confirmation (StepUp), deleting a fresh one and the name typed again.
 *
 * Directory groups follow the directory and the administrator group the
 * user roles; both are shown read-only. Groups audits every change, in the
 * name of the signed-in administrator (ActorProvider::actingAs).
 */
#[IsGranted('ROLE_TENANT_ADMIN')]
final class GroupSettingsController extends TenantAdminHttp
{
    private const string PURPOSE = 'group_administration';
    private const array ACTIONS = ['update', 'add', 'remove', 'delete'];
    private const int SUGGESTIONS = 500;

    public function __construct(
        EntityManagerInterface $entityManager,
        TenantRepository $tenants,
        TenantContext $context,
        StepUp $stepUp,
        private readonly Groups $groups,
        private readonly ActorProvider $actors,
    ) {
        parent::__construct($entityManager, $tenants, $context, $stepUp);
    }

    #[Route('/settings/groups', name: 'settings_groups', methods: ['GET', 'POST'])]
    public function list(Request $request): Response
    {
        [$account, $admin] = $this->administrator();
        $form = ['name' => '', 'description' => ''];
        $error = null;
        if ($request->isMethod('POST')) {
            $form = [
                'name' => self::field($request, 'name', Group::MAX_NAME_LENGTH + 1),
                'description' => self::field($request, 'description', Group::MAX_DESCRIPTION_LENGTH + 1),
            ];
            $error = $this->precheck($request, $account, $admin, 'group_new', self::PURPOSE);
            if (null === $error) {
                try {
                    $group = $this->actors->actingAs(self::actor($account), fn (): Group => $this->groups->create($form['name'], $form['description']));
                    $this->addFlash('success', 'settings.groups.done.create');

                    return $this->redirectToRoute('settings_group', ['id' => $group->id()], Response::HTTP_SEE_OTHER);
                } catch (GroupExists) {
                    $error = 'settings.groups.error.exists';
                } catch (\InvalidArgumentException) {
                    $error = 'settings.groups.error.values';
                }
            }
        }

        return $this->page('settings/groups.html.twig', [
            'groups' => $this->groups->all(),
            'counts' => $this->memberCounts(),
            'form' => $form,
            'error' => $error,
            'step_up_needed' => $this->stepUpNeeded($request, $account),
        ], null === $error ? Response::HTTP_OK : Response::HTTP_UNPROCESSABLE_ENTITY);
    }

    #[Route('/settings/groups/{id}', name: 'settings_group', methods: ['GET'])]
    public function show(Request $request, string $id): Response
    {
        [$account] = $this->administrator();

        return $this->detail($request, $account, $this->groupOr404($id), null);
    }

    #[Route('/settings/groups/{id}', name: 'settings_group_action', methods: ['POST'])]
    public function act(Request $request, string $id): Response
    {
        [$account, $admin] = $this->administrator();
        $group = $this->groupOr404($id);
        $action = self::field($request, 'action', 16);
        if (!\in_array($action, self::ACTIONS, true) || GroupSource::Local !== $group->source()) {
            return $this->detail($request, $account, $group, 'settings.groups.error.action');
        }
        // Deleting needs the group name typed again and a fresh code; the
        // name is checked first, so a typo does not use up a code.
        if ('delete' === $action && Account::canonical(self::field($request, 'confirm_name', Group::MAX_NAME_LENGTH + 1)) !== $group->canonicalName()) {
            return $this->detail($request, $account, $group, 'settings.groups.error.confirm_name');
        }
        $error = $this->precheck($request, $account, $admin, 'group_'.$group->id(), self::PURPOSE, 'delete' === $action);
        if (null !== $error) {
            return $this->detail($request, $account, $group, $error);
        }

        switch ($action) {
            case 'update':
                try {
                    $name = self::field($request, 'name', Group::MAX_NAME_LENGTH + 1);
                    $description = self::field($request, 'description', Group::MAX_DESCRIPTION_LENGTH + 1);
                    $changed = $this->actors->actingAs(self::actor($account), fn (): bool => $this->groups->update($group, $name, $description));
                } catch (GroupExists) {
                    return $this->detail($request, $account, $group, 'settings.groups.error.exists');
                } catch (\InvalidArgumentException) {
                    return $this->detail($request, $account, $group, 'settings.groups.error.values');
                }
                $this->addFlash('success', $changed ? 'settings.groups.done.update' : 'settings.sign_in.unchanged');
                break;
            case 'add':
                $user = $this->userNamed(self::field($request, 'username', 256));
                if (null === $user) {
                    return $this->detail($request, $account, $group, 'settings.groups.error.no_user');
                }
                $added = $this->actors->actingAs(self::actor($account), fn (): bool => $this->groups->addMember($group, $user));
                $this->addFlash('success', $added ? 'settings.groups.done.add' : 'settings.groups.done.already_member');
                break;
            case 'remove':
                $userId = self::field($request, 'user_id', 64);
                $user = Uuid::isValid($userId) ? $this->entityManager->find(TenantUser::class, strtolower($userId)) : null;
                if (!$user instanceof TenantUser) {
                    return $this->detail($request, $account, $group, 'settings.groups.error.no_user');
                }
                $removed = $this->actors->actingAs(self::actor($account), fn (): bool => $this->groups->removeMember($group, $user));
                $this->addFlash('success', $removed ? 'settings.groups.done.remove' : 'settings.groups.done.not_member');
                break;
            default:
                try {
                    $this->actors->actingAs(self::actor($account), fn () => $this->groups->delete($group));
                } catch (GroupInUse $e) {
                    return $this->detail($request, $account, $group, 'settings.groups.error.in_use_'.$e->reason);
                }
                $this->addFlash('success', 'settings.groups.done.delete');

                return $this->redirectToRoute('settings_groups', status: Response::HTTP_SEE_OTHER);
        }

        return $this->redirectToRoute('settings_group', ['id' => $group->id()], Response::HTTP_SEE_OTHER);
    }

    private function detail(Request $request, AuthenticatedAccount $account, Group $group, ?string $error): Response
    {
        $members = $this->groups->members($group);

        return $this->page('settings/group.html.twig', [
            'group' => $group,
            'members' => $members,
            'candidates' => GroupSource::Local === $group->source() ? $this->candidates($members) : [],
            'local' => GroupSource::Local === $group->source(),
            'prefix' => $this->tenant()->prefix()->value,
            'error' => $error,
            'step_up_needed' => $this->stepUpNeeded($request, $account),
        ], null === $error ? Response::HTTP_OK : Response::HTTP_UNPROCESSABLE_ENTITY);
    }

    /**
     * Accounts that are not yet members, offered as suggestions when adding one.
     *
     * @param list<TenantUser> $members
     *
     * @return list<TenantUser>
     */
    private function candidates(array $members): array
    {
        $memberIds = array_map(static fn (TenantUser $u): string => $u->id(), $members);
        /** @var list<TenantUser> $users */
        $users = $this->entityManager->createQueryBuilder()
            ->select('u')->from(TenantUser::class, 'u')
            ->orderBy('u.usernameCanonical', 'ASC')
            ->setMaxResults(self::SUGGESTIONS + \count($memberIds))
            ->getQuery()->getResult();

        return \array_slice(array_values(array_filter($users, static fn (TenantUser $u): bool => !\in_array($u->id(), $memberIds, true))), 0, self::SUGGESTIONS);
    }

    /**
     * @return array<string, int> member count by group id
     */
    private function memberCounts(): array
    {
        $rows = $this->entityManager->createQueryBuilder()
            ->select('IDENTITY(m.group) AS grp', 'COUNT(m.user) AS members')
            ->from(GroupMembership::class, 'm')
            ->groupBy('m.group')
            ->getQuery()->getArrayResult();
        $counts = [];
        foreach ($rows as $row) {
            if (\is_array($row) && \is_string($row['grp'] ?? null) && is_numeric($row['members'] ?? null)) {
                $counts[$row['grp']] = (int) $row['members'];
            }
        }

        return $counts;
    }

    /**
     * A user of the tenant by name, with or without the tenant's prefix.
     */
    private function userNamed(string $name): ?TenantUser
    {
        $prefix = $this->tenant()->prefix()->value.'\\';
        if (0 === strncasecmp($name, $prefix, \strlen($prefix))) {
            $name = substr($name, \strlen($prefix));
        }
        if ('' === $name) {
            return null;
        }

        return $this->entityManager->getRepository(TenantUser::class)->findOneBy(['usernameCanonical' => Account::canonical($name)]);
    }

    private function groupOr404(string $id): Group
    {
        $group = Uuid::isValid($id) ? $this->groups->get(strtolower($id)) : null;

        return $group instanceof Group ? $group : throw $this->createNotFoundException();
    }

    private static function field(Request $request, string $name, int $max): string
    {
        $value = $request->request->get($name);

        return \is_string($value) ? mb_substr(trim($value), 0, $max) : '';
    }
}
