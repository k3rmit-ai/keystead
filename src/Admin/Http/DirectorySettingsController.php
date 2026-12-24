<?php

declare(strict_types=1);

namespace Keystead\Admin\Http;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Audit\Actor;
use Keystead\Audit\ActorType;
use Keystead\Directory\DirectoryInspector;
use Keystead\Directory\DirectoryMappings;
use Keystead\Directory\Domain\DirectoryConnection;
use Keystead\Directory\Domain\EntraConnection;
use Keystead\Directory\Sync\DirectorySync;
use Keystead\Identity\Account\Account;
use Keystead\Identity\Account\TenantRole;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Directory\DirectoryUnavailable;
use Keystead\Identity\Group\GroupExists;
use Keystead\Identity\Group\GroupInUse;
use Keystead\Identity\Security\AuthenticatedAccount;
use Keystead\Identity\Security\StepUp;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tenancy\TenantRepository;
use Psr\Clock\ClockInterface;
use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\EventListener\AbstractSessionListener;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Http\Attribute\IsGranted;
use Symfony\Component\Uid\Uuid;

/**
 * The tenant's directory for its administrators (ADR 0025, 0026), Active
 * Directory, LDAP or Microsoft Entra ID: connection
 * (read-only), connection test, test sign-in with a preview of role and
 * groups, group mappings and the synchronisation.
 *
 * The connection itself is changed only on the server's command line
 * (keystead:directory:configure): whoever can point the tenant at another
 * directory server can sign in as anybody in it.
 *
 * Actions that change something, or check a person's password, need a
 * TOTP code (StepUp); a password check needs a fresh one every time and
 * counts against the same per-name limit as signing in, so it cannot be
 * used to guess directory passwords (review 1.0, #2). Everything that
 * asks the directory is rate-limited per administrator.
 */
final class DirectorySettingsController extends AbstractController
{
    private const array ACTIONS = ['test', 'test_user', 'search', 'map', 'unmap', 'preview', 'sync'];
    /** Actions that change something or check a password. */
    private const array CONFIRMED = ['test_user_password', 'map', 'unmap', 'sync'];

    public function __construct(
        private readonly EntityManagerInterface $entityManager,
        private readonly TenantRepository $tenants,
        private readonly TenantContext $context,
        private readonly ClockInterface $clock,
        private readonly DirectoryInspector $inspector,
        private readonly DirectoryMappings $mappings,
        private readonly DirectorySync $sync,
        private readonly StepUp $stepUp,
        #[Autowire(service: 'limiter.keystead_directory_admin')]
        private readonly RateLimiterFactoryInterface $limiter,
        #[Autowire(service: 'limiter.keystead_directory_sign_in')]
        private readonly RateLimiterFactoryInterface $nameLimiter,
    ) {
    }

    #[Route('/settings/directory', name: 'settings_directory', methods: ['GET'])]
    #[IsGranted('ROLE_TENANT_ADMIN')]
    public function show(Request $request): Response
    {
        [$account] = $this->administrator();

        return $this->page($request, $account, []);
    }

    #[Route('/settings/directory', name: 'settings_directory_action', methods: ['POST'])]
    #[IsGranted('ROLE_TENANT_ADMIN')]
    public function act(Request $request): Response
    {
        [$account, $admin] = $this->administrator();
        $action = self::field($request, 'action', 32);
        if (!\in_array($action, self::ACTIONS, true) || null === $this->inspector->connection()) {
            return $this->page($request, $account, ['error' => 'settings.directory.error.action'], Response::HTTP_UNPROCESSABLE_ENTITY);
        }
        $token = $request->request->get('_csrf_token');
        if (!$this->isCsrfTokenValid('settings_directory', \is_string($token) ? $token : null)) {
            return $this->page($request, $account, ['error' => 'settings.directory.error.expired'], Response::HTTP_UNPROCESSABLE_ENTITY);
        }
        $password = 'test_user' === $action ? $request->request->get('password') : null;
        $password = \is_string($password) && '' !== $password ? $password : null;
        $actor = Actor::of(ActorType::User, $account->accountId, $account->label);
        if (\in_array(null !== $password ? 'test_user_password' : $action, self::CONFIRMED, true)) {
            $code = $request->request->get('code');
            $confirmed = $this->stepUp->confirm($admin, \is_string($code) ? $code : '', $actor, 'directory_settings', $request->getSession(), null !== $password);
            if ('ok' !== $confirmed) {
                return $this->page($request, $account, ['error' => 'settings.sign_in.error.code_'.$confirmed], Response::HTTP_UNPROCESSABLE_ENTITY);
            }
        }
        if (!$this->limiter->create($this->context->current()->value.'|'.$account->accountId)->consume()->isAccepted()) {
            return $this->page($request, $account, ['error' => 'settings.directory.error.throttled'], Response::HTTP_TOO_MANY_REQUESTS);
        }

        try {
            return match ($action) {
                'test' => $this->page($request, $account, ['tested' => $this->inspector->testConnection()]),
                'test_user' => $this->testUser($request, $account, $password, $actor),
                'search' => $this->page($request, $account, [
                    'query' => self::field($request, 'query', 190),
                    'found' => $this->inspector->searchGroups(self::field($request, 'query', 190)),
                ]),
                'map' => $this->map($request, $account, $actor),
                'unmap' => $this->unmap($request, $account, $actor),
                'preview' => $this->page($request, $account, ['report' => $this->sync->run($actor, true)]),
                default => $this->synchronise($request, $account, $actor),
            };
        } catch (DirectoryUnavailable $e) {
            return $this->page($request, $account, ['error' => 'settings.directory.error.unavailable', 'detail' => mb_substr($e->getMessage(), 0, 300)], Response::HTTP_BAD_GATEWAY);
        } finally {
            if (null !== $password) {
                sodium_memzero($password);
            }
        }
    }

    private function testUser(Request $request, AuthenticatedAccount $account, #[\SensitiveParameter] ?string $password, Actor $actor): Response
    {
        $username = self::field($request, 'username', 256);
        $nameLimit = null;
        if (null !== $password) {
            // The limit of directory sign-ins per tenant and name (TenantLoginAuthenticator::askDirectory).
            $nameLimit = $this->nameLimiter->create(($this->tenants->find($this->context->current())?->prefix()->value ?? '?').'|'.hash('sha256', Account::canonical($username)));
            if (!$nameLimit->consume()->isAccepted()) {
                return $this->page($request, $account, ['username' => $username, 'error' => 'settings.directory.error.throttled_name'], Response::HTTP_TOO_MANY_REQUESTS);
            }
        }
        try {
            $preview = $this->inspector->previewUser($username, $password, $actor);
        } catch (\InvalidArgumentException) {
            return $this->page($request, $account, ['username' => $username, 'error' => 'settings.directory.error.entra_password'], Response::HTTP_UNPROCESSABLE_ENTITY);
        }
        if (null === $preview) {
            return $this->page($request, $account, ['username' => $username, 'error' => 'settings.directory.error.no_user'], Response::HTTP_UNPROCESSABLE_ENTITY);
        }
        if (true === $preview->passwordAccepted) {
            $nameLimit?->reset();
        }
        $names = [];
        foreach ($this->mappings->all() as $mapping) {
            $group = $mapping->group();
            if (null !== $group && \in_array($group->id(), $preview->assignment->groupIds, true)) {
                $names[] = $group->name();
            }
        }

        return $this->page($request, $account, ['username' => $username, 'preview' => $preview, 'preview_groups' => $names]);
    }

    private function map(Request $request, AuthenticatedAccount $account, Actor $actor): Response
    {
        $roleValue = self::field($request, 'role', 32);
        $role = '' === $roleValue ? null : TenantRole::tryFrom($roleValue);
        $import = '1' === $request->request->get('import');
        $name = self::field($request, 'group_name', 190);
        if (('' !== $roleValue && null === $role) || (null === $role && !$import)) {
            return $this->page($request, $account, ['error' => 'settings.directory.error.role_or_import'], Response::HTTP_UNPROCESSABLE_ENTITY);
        }
        $group = $this->inspector->findGroup(self::field($request, 'group_id', 64));
        if (null === $group) {
            return $this->page($request, $account, ['error' => 'settings.directory.error.no_group'], Response::HTTP_UNPROCESSABLE_ENTITY);
        }
        try {
            $this->mappings->map($group, $role, $import, $import && '' !== $name ? $name : null, $actor);
        } catch (GroupExists) {
            return $this->page($request, $account, ['error' => 'settings.directory.error.group_exists'], Response::HTTP_UNPROCESSABLE_ENTITY);
        } catch (\InvalidArgumentException) {
            return $this->page($request, $account, ['error' => 'settings.directory.error.mapping'], Response::HTTP_UNPROCESSABLE_ENTITY);
        }
        $this->addFlash('success', 'settings.directory.mapped');

        return $this->redirectToRoute('settings_directory', status: Response::HTTP_SEE_OTHER);
    }

    private function unmap(Request $request, AuthenticatedAccount $account, Actor $actor): Response
    {
        $id = self::field($request, 'mapping', 36);
        $mapping = Uuid::isValid($id) ? $this->mappings->get(strtolower($id)) : null;
        if (null === $mapping) {
            return $this->page($request, $account, ['error' => 'settings.directory.error.no_mapping'], Response::HTTP_UNPROCESSABLE_ENTITY);
        }
        try {
            $this->mappings->unmap($mapping, $actor);
        } catch (GroupInUse $e) {
            return $this->page($request, $account, ['error' => 'settings.directory.error.group_in_use.'.$e->reason], Response::HTTP_CONFLICT);
        }
        $this->addFlash('success', 'settings.directory.unmapped');

        return $this->redirectToRoute('settings_directory', status: Response::HTTP_SEE_OTHER);
    }

    private function synchronise(Request $request, AuthenticatedAccount $account, Actor $actor): Response
    {
        $report = $this->sync->run($actor, false, '1' === $request->request->get('allow_mass_change'));

        return $this->page($request, $account, ['report' => $report]);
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

    private static function field(Request $request, string $name, int $max): string
    {
        $value = $request->request->get($name);

        return \is_string($value) ? mb_substr(trim($value), 0, $max) : '';
    }

    /**
     * @param array<string, mixed> $parameters
     */
    private function page(Request $request, AuthenticatedAccount $account, array $parameters, int $status = Response::HTTP_OK): Response
    {
        $tenant = $this->tenants->find($this->context->current());
        if (!$tenant instanceof Tenant) {
            throw $this->createAccessDeniedException();
        }
        $connection = $this->inspector->connection();
        $kind = $connection instanceof EntraConnection ? 'entra' : 'ldap';
        $response = $this->render('settings/directory.html.twig', $parameters + [
            'tenant' => $tenant,
            'connection' => $connection,
            'kind' => $kind,
            'in_use' => match (true) {
                $connection instanceof EntraConnection => 'entra' === $tenant->signInPolicy()->source->value,
                $connection instanceof DirectoryConnection => $connection->type() === $tenant->signInPolicy()->source,
                default => false,
            },
            'expires_soon' => $connection instanceof EntraConnection && $connection->credentialExpiresSoon($this->clock->now()),
            'mappings' => $this->mappings->all(),
            'roles' => TenantRole::cases(),
            'error' => null,
            'step_up_needed' => !$this->stepUp->isRecent($request->getSession(), $account->accountId),
        ], new Response(status: $status));
        $response->headers->set('Cache-Control', 'no-store, private');
        $response->headers->set(AbstractSessionListener::NO_AUTO_CACHE_CONTROL_HEADER, 'true');

        return $response;
    }
}
