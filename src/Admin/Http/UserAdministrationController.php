<?php

declare(strict_types=1);

namespace Keystead\Admin\Http;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Audit\Actor;
use Keystead\Audit\ActorProvider;
use Keystead\Audit\ActorType;
use Keystead\Identity\Account\TenantRole;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Account\UserAdministration;
use Keystead\Identity\Account\UserAdministrationRefused;
use Keystead\Identity\Group\Group;
use Keystead\Identity\Group\Groups;
use Keystead\Identity\Group\GroupSource;
use Keystead\Identity\Security\AuthenticatedAccount;
use Keystead\Identity\Security\StepUp;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tenancy\TenantRepository;
use Psr\Clock\ClockInterface;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\EventListener\AbstractSessionListener;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Http\Attribute\IsGranted;
use Symfony\Component\Uid\Uuid;

/**
 * Tenant administrators manage the tenant's accounts (ADR 0023): list,
 * create local accounts with an activation code, disable and enable,
 * unlock, reset password or second factor, change the role, add the
 * account to local groups or remove it from them.
 *
 * Every change needs a recent second-factor confirmation (StepUp). Codes
 * are shown once, in the response to the change, never stored in a page
 * that could be reloaded from a cache. Emergency access is not changed
 * here (command line only, ADR 0022).
 */
final class UserAdministrationController extends AbstractController
{
    private const int LIST_LIMIT = 500;
    private const array ACTIONS = ['disable', 'enable', 'unlock', 'reset_second_factor', 'reset_password', 'role', 'email', 'end_sessions', 'delete', 'group_add', 'group_remove'];

    public function __construct(
        private readonly EntityManagerInterface $entityManager,
        private readonly TenantRepository $tenants,
        private readonly TenantContext $context,
        private readonly UserAdministration $administration,
        private readonly StepUp $stepUp,
        private readonly ClockInterface $clock,
        private readonly Groups $groups,
        private readonly ActorProvider $actors,
    ) {
    }

    #[Route('/settings/users', name: 'settings_users', methods: ['GET'])]
    #[IsGranted('ROLE_TENANT_ADMIN')]
    public function list(Request $request): Response
    {
        $this->administrator();
        $q = $request->query->all()['q'] ?? '';
        $q = \is_string($q) ? mb_substr(trim($q), 0, 100) : '';

        $query = $this->entityManager->createQueryBuilder()
            ->select('u')->from(TenantUser::class, 'u')
            ->orderBy('u.usernameCanonical', 'ASC')
            ->setMaxResults(self::LIST_LIMIT + 1);
        if ('' !== $q) {
            $like = '%'.strtr(mb_strtolower($q), ['!' => '!!', '%' => '!%', '_' => '!_']).'%';
            $query->where("u.usernameCanonical LIKE :q ESCAPE '!' OR LOWER(u.displayName) LIKE :q ESCAPE '!'")->setParameter('q', $like);
        }
        /** @var list<TenantUser> $users */
        $users = $query->getQuery()->getResult();

        return $this->page('settings/users.html.twig', [
            'users' => \array_slice($users, 0, self::LIST_LIMIT),
            'more' => \count($users) > self::LIST_LIMIT,
            'q' => $q,
            'prefix' => $this->tenant()->prefix()->value,
            'now' => $this->clock->now(),
        ]);
    }

    #[Route('/settings/users/new', name: 'settings_user_new', methods: ['GET', 'POST'])]
    #[IsGranted('ROLE_TENANT_ADMIN')]
    public function create(Request $request): Response
    {
        [$account, $admin] = $this->administrator();
        $form = ['username' => '', 'display_name' => '', 'email' => '', 'role' => TenantRole::User->value];
        $error = null;
        if ($request->isMethod('POST')) {
            $form = [
                'username' => self::field($request, 'username', 256),
                'display_name' => self::field($request, 'display_name', 190),
                'email' => self::field($request, 'email', 254),
                'role' => self::field($request, 'role', 32),
            ];
            $role = TenantRole::tryFrom($form['role']);
            $error = $this->precheck($request, $account, $admin, 'user_new');
            if (null === $error && null === $role) {
                $error = 'settings.users.error.role';
            }
            if (null === $error) {
                try {
                    if ('' !== $form['email'] && false === filter_var($form['email'], \FILTER_VALIDATE_EMAIL)) {
                        throw new \DomainException('email');
                    }
                    [$user, $code] = $this->administration->create($form['username'], $form['display_name'], $role, self::actor($account), $form['email']);

                    return $this->page('settings/user_code.html.twig', [
                        'user' => $user,
                        'prefix' => $this->tenant()->prefix()->value,
                        'code' => $code,
                        'kind' => 'created',
                    ]);
                } catch (UserAdministrationRefused $e) {
                    $error = 'settings.users.error.'.$e->reason;
                } catch (\DomainException) {
                    $error = 'settings.users.error.email';
                } catch (\InvalidArgumentException) {
                    $error = 'settings.users.error.username';
                }
            }
        }

        return $this->page('settings/user_new.html.twig', [
            'form' => $form,
            'roles' => TenantRole::cases(),
            'error' => $error,
            'step_up_needed' => !$this->stepUp->isRecent($request->getSession(), $account->accountId),
        ], null === $error ? Response::HTTP_OK : Response::HTTP_UNPROCESSABLE_ENTITY);
    }

    #[Route('/settings/users/{id}', name: 'settings_user', methods: ['GET'])]
    #[IsGranted('ROLE_TENANT_ADMIN')]
    public function show(Request $request, string $id): Response
    {
        [$account] = $this->administrator();

        return $this->detail($request, $account, $this->userOr404($id), null);
    }

    #[Route('/settings/users/{id}', name: 'settings_user_action', methods: ['POST'])]
    #[IsGranted('ROLE_TENANT_ADMIN')]
    public function act(Request $request, string $id): Response
    {
        [$account, $admin] = $this->administrator();
        $user = $this->userOr404($id);
        $action = self::field($request, 'action', 32);
        if (!\in_array($action, self::ACTIONS, true)) {
            return $this->detail($request, $account, $user, 'settings.users.error.action');
        }
        // Deleting needs a fresh code and the user name typed again.
        $error = $this->precheck($request, $account, $admin, 'user_'.$user->id(), 'delete' === $action);
        if (null !== $error) {
            return $this->detail($request, $account, $user, $error);
        }
        if ('delete' === $action && self::field($request, 'confirm_username', 256) !== $user->username()) {
            return $this->detail($request, $account, $user, 'settings.users.error.confirm_username');
        }

        if ('group_add' === $action || 'group_remove' === $action) {
            return $this->changeMembership($request, $account, $user, $action);
        }

        $actor = self::actor($account);
        if ('delete' === $action) {
            try {
                $this->administration->delete($user->id(), $admin, $actor);
            } catch (UserAdministrationRefused $e) {
                return $this->detail($request, $account, $this->userOr404($id), 'settings.users.error.'.$e->reason);
            }
            $this->addFlash('success', 'settings.users.done.delete');

            return $this->redirectToRoute('settings_users', status: Response::HTTP_SEE_OTHER);
        }
        try {
            $code = null;
            switch ($action) {
                case 'disable':
                    $this->administration->disable($user->id(), $admin, $actor);
                    break;
                case 'enable':
                    $this->administration->enable($user->id(), $admin, $actor);
                    break;
                case 'unlock':
                    $this->administration->unlock($user->id(), $admin, $actor);
                    break;
                case 'reset_second_factor':
                    $code = $this->administration->resetSecondFactor($user->id(), $admin, $actor);
                    break;
                case 'reset_password':
                    $code = $this->administration->resetPassword($user->id(), $admin, $actor);
                    break;
                case 'end_sessions':
                    $this->administration->endSessions($user->id(), $admin, $actor);
                    break;
                case 'email':
                    try {
                        $this->administration->changeEmail($user->id(), self::field($request, 'email', 254), $admin, $actor);
                    } catch (\InvalidArgumentException) {
                        return $this->detail($request, $account, $user, 'settings.users.error.email');
                    }
                    break;
                default:
                    $role = TenantRole::tryFrom(self::field($request, 'role', 32));
                    if (null === $role) {
                        return $this->detail($request, $account, $user, 'settings.users.error.role');
                    }
                    $code = $this->administration->changeRole($user->id(), $role, $admin, $actor);
            }
        } catch (UserAdministrationRefused $e) {
            return $this->detail($request, $account, $this->userOr404($id), 'settings.users.error.'.$e->reason);
        }

        $user = $this->userOr404($id);
        if (null !== $code) {
            return $this->page('settings/user_code.html.twig', [
                'user' => $user,
                'prefix' => $this->tenant()->prefix()->value,
                'code' => $code,
                'kind' => match ($action) {
                    'reset_password' => 'password',
                    'role' => 'role',
                    default => 'second_factor',
                },
            ]);
        }
        $this->addFlash('success', 'settings.users.done.'.$action);

        return $this->redirectToRoute('settings_user', ['id' => $user->id()], Response::HTTP_SEE_OTHER);
    }

    /**
     * Group memberships are changed through Groups, in the administrator's
     * name, so the audit log shows who did it. Only local groups change
     * here; directory groups follow the directory, the administrator group
     * follows the roles.
     */
    private function changeMembership(Request $request, AuthenticatedAccount $account, TenantUser $user, string $action): Response
    {
        $groupId = self::field($request, 'group_id', 64);
        $group = Uuid::isValid($groupId) ? $this->groups->get(strtolower($groupId)) : null;
        if (!$group instanceof Group || GroupSource::Local !== $group->source()) {
            return $this->detail($request, $account, $user, 'settings.users.error.group');
        }
        if ('group_add' === $action) {
            $added = $this->actors->actingAs(self::actor($account), fn (): bool => $this->groups->addMember($group, $user));
            $this->addFlash('success', $added ? 'settings.groups.done.add' : 'settings.groups.done.already_member');
        } else {
            $removed = $this->actors->actingAs(self::actor($account), fn (): bool => $this->groups->removeMember($group, $user));
            $this->addFlash('success', $removed ? 'settings.groups.done.remove' : 'settings.groups.done.not_member');
        }

        return $this->redirectToRoute('settings_user', ['id' => $user->id()], Response::HTTP_SEE_OTHER);
    }

    /**
     * CSRF first, then the second-factor confirmation.
     */
    private function precheck(Request $request, AuthenticatedAccount $account, TenantUser $admin, string $csrfId, bool $fresh = false): ?string
    {
        $token = $request->request->get('_csrf_token');
        if (!$this->isCsrfTokenValid($csrfId, \is_string($token) ? $token : null)) {
            return 'settings.users.error.expired';
        }
        $code = $request->request->get('code');
        $confirmed = $this->stepUp->confirm($admin, \is_string($code) ? $code : '', self::actor($account), 'user_administration', $request->getSession(), $fresh);

        return 'ok' === $confirmed ? null : 'settings.sign_in.error.code_'.$confirmed;
    }

    private function detail(Request $request, AuthenticatedAccount $account, TenantUser $user, ?string $error): Response
    {
        $byName = static fn (Group $a, Group $b): int => strcmp($a->canonicalName(), $b->canonicalName());
        $memberOf = $this->groups->groupsOf($user);
        usort($memberOf, $byName);
        $member = array_map(static fn (Group $g): string => $g->id(), $memberOf);
        $addable = array_values(array_filter(
            $this->groups->all(),
            static fn (Group $g): bool => GroupSource::Local === $g->source() && !\in_array($g->id(), $member, true),
        ));

        return $this->page('settings/user.html.twig', [
            'groups' => $memberOf,
            'addable_groups' => $addable,
            'user' => $user,
            'prefix' => $this->tenant()->prefix()->value,
            'roles' => TenantRole::cases(),
            'self' => $user->id() === $account->accountId,
            'error' => $error,
            'now' => $this->clock->now(),
            'step_up_needed' => !$this->stepUp->isRecent($request->getSession(), $account->accountId),
        ], null === $error ? Response::HTTP_OK : Response::HTTP_UNPROCESSABLE_ENTITY);
    }

    /**
     * @return array{AuthenticatedAccount, TenantUser}
     */
    private function administrator(): array
    {
        $account = $this->getUser();
        if (!$account instanceof AuthenticatedAccount || $account->isPlatformAdmin()) {
            throw $this->createAccessDeniedException();
        }
        $admin = $this->entityManager->find(TenantUser::class, $account->accountId);
        if (!$admin instanceof TenantUser || TenantRole::TenantAdmin !== $admin->role()) {
            throw $this->createAccessDeniedException();
        }

        return [$account, $admin];
    }

    private function tenant(): Tenant
    {
        return $this->tenants->find($this->context->current()) ?? throw $this->createAccessDeniedException();
    }

    private function userOr404(string $id): TenantUser
    {
        $user = Uuid::isValid($id) ? $this->entityManager->find(TenantUser::class, strtolower($id)) : null;

        return $user instanceof TenantUser ? $user : throw $this->createNotFoundException();
    }

    private static function actor(AuthenticatedAccount $account): Actor
    {
        return Actor::of(ActorType::User, $account->accountId, $account->label);
    }

    private static function field(Request $request, string $name, int $max): string
    {
        $value = $request->request->get($name);

        return \is_string($value) ? mb_substr(trim($value), 0, $max) : '';
    }

    /**
     * @param array<string, mixed> $parameters
     */
    private function page(string $template, array $parameters, int $status = Response::HTTP_OK): Response
    {
        $response = $this->render($template, $parameters, new Response(status: $status));
        $response->headers->set('Cache-Control', 'no-store, private');
        $response->headers->set(AbstractSessionListener::NO_AUTO_CACHE_CONTROL_HEADER, 'true');

        return $response;
    }
}
