<?php

declare(strict_types=1);

namespace Keystead\Admin\Http\Platform;

use Doctrine\DBAL\Exception\UniqueConstraintViolationException;
use Doctrine\ORM\EntityManagerInterface;
use Keystead\Admin\Platform\TenantOverview;
use Keystead\Audit\ActorProvider;
use Keystead\Crypto\RootKey\RootKeyUnavailable;
use Keystead\Identity\Account\TenantRole;
use Keystead\Identity\Account\UserAdministration;
use Keystead\Identity\Account\UserAdministrationRefused;
use Keystead\Identity\Security\AuthenticatedAccount;
use Keystead\Identity\Security\StepUp;
use Keystead\Shared\Settings\PlatformSettings;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\AdminVisibility;
use Keystead\Tenancy\Domain\InvalidTenantPrefix;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tenancy\Domain\TenantId;
use Keystead\Tenancy\Domain\TenantPrefix;
use Keystead\Tenancy\TenantLifecycle;
use Keystead\Tenancy\TenantProvisioner;
use Keystead\Tenancy\TenantRepository;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Http\Attribute\IsGranted;

/**
 * Tenants in the platform administration (ADR 0028): list, create,
 * disable, enable, delete, and a first administrator with an activation
 * code. Every change needs CSRF and a fresh TOTP code and is audited with
 * the platform administrator as actor.
 *
 * The administrator visibility is only shown: it is set from the
 * installation default when a tenant is created and changed on the
 * server's command line only (ADR 0019).
 */
#[IsGranted('ROLE_PLATFORM_ADMIN')]
final class TenantsController extends PlatformHttp
{
    private const array ACTIONS = ['disable', 'enable', 'delete', 'create_admin'];

    public function __construct(
        EntityManagerInterface $entityManager,
        StepUp $stepUp,
        private readonly TenantRepository $tenants,
        private readonly TenantProvisioner $provisioner,
        private readonly TenantLifecycle $lifecycle,
        private readonly TenantOverview $overview,
        private readonly TenantContext $context,
        private readonly UserAdministration $users,
        private readonly PlatformSettings $settings,
        private readonly ActorProvider $actors,
    ) {
        parent::__construct($entityManager, $stepUp);
    }

    #[Route('/platform/tenants', name: 'platform_tenants', methods: ['GET'])]
    public function list(): Response
    {
        $this->administrator();
        $tenants = $this->tenants->all();
        usort($tenants, static fn (Tenant $a, Tenant $b): int => strcmp($a->prefix()->value, $b->prefix()->value));

        return $this->page('platform/tenants.html.twig', [
            'tenants' => $tenants,
            'users' => $this->overview->userCounts(),
        ]);
    }

    #[Route('/platform/tenants/new', name: 'platform_tenant_new', methods: ['GET', 'POST'])]
    public function create(Request $request): Response
    {
        [$account, $admin] = $this->administrator();
        $prefix = strtoupper(self::field($request, 'prefix', 32));
        $name = self::field($request, 'name', 200);
        if (!$request->isMethod('POST')) {
            return $this->createPage($request, $account, '', '', null);
        }

        $error = $this->precheck($request, $account, $admin, 'platform_tenant_new', 'tenant_create');
        if (null !== $error) {
            return $this->createPage($request, $account, $prefix, $name, $error);
        }
        try {
            $parsed = TenantPrefix::fromString($prefix);
        } catch (InvalidTenantPrefix) {
            return $this->createPage($request, $account, $prefix, $name, 'platform.tenants.error.prefix');
        }
        if (null !== $this->tenants->findByPrefix($parsed)) {
            return $this->createPage($request, $account, $prefix, $name, 'platform.tenants.error.exists');
        }

        try {
            $tenant = $this->actors->actingAs(self::actor($account), fn (): Tenant => $this->provisioner->create($parsed, $name, $this->defaultVisibility()));
        } catch (\InvalidArgumentException) {
            return $this->createPage($request, $account, $prefix, $name, 'platform.tenants.error.name');
        } catch (UniqueConstraintViolationException) {
            return $this->createPage($request, $account, $prefix, $name, 'platform.tenants.error.exists');
        } catch (RootKeyUnavailable) {
            return $this->createPage($request, $account, $prefix, $name, 'platform.tenants.error.root_key');
        }
        $this->addFlash('success', 'platform.tenants.done.created');

        return $this->redirectToRoute('platform_tenant', ['id' => $tenant->id()->value], Response::HTTP_SEE_OTHER);
    }

    #[Route('/platform/tenants/{id}', name: 'platform_tenant', methods: ['GET'])]
    public function show(Request $request, string $id): Response
    {
        [$account] = $this->administrator();

        return $this->detail($request, $account, $this->tenantOr404($id), null);
    }

    #[Route('/platform/tenants/{id}', name: 'platform_tenant_action', methods: ['POST'])]
    public function act(Request $request, string $id): Response
    {
        [$account, $admin] = $this->administrator();
        $tenant = $this->tenantOr404($id);
        $action = self::field($request, 'action', 32);
        if (!\in_array($action, self::ACTIONS, true)) {
            return $this->detail($request, $account, $tenant, 'platform.tenants.error.action');
        }
        // Destructive or account-creating actions always need a code of their own.
        $fresh = \in_array($action, ['delete', 'create_admin'], true);
        $error = $this->precheck($request, $account, $admin, 'platform_tenant_'.$tenant->id()->value, 'tenant_'.$action, $fresh);
        if (null !== $error) {
            return $this->detail($request, $account, $tenant, $error);
        }
        $actor = self::actor($account);

        switch ($action) {
            case 'disable':
                $this->actors->actingAs($actor, fn (): bool => $this->lifecycle->disable($tenant));
                break;
            case 'enable':
                $this->actors->actingAs($actor, fn (): bool => $this->lifecycle->enable($tenant));
                break;
            case 'delete':
                if (!hash_equals($tenant->prefix()->value, strtoupper(self::field($request, 'confirm_prefix', 32)))) {
                    return $this->detail($request, $account, $tenant, 'platform.tenants.error.confirm_prefix');
                }
                // Decided under a row lock: a concurrent "enable" must not lose against a stale check.
                if (!$this->actors->actingAs($actor, fn (): bool => $this->lifecycle->deleteIfDisabled($tenant))) {
                    return $this->detail($request, $account, $this->tenantOr404($tenant->id()->value), 'platform.tenants.error.delete_active');
                }
                $this->addFlash('success', 'platform.tenants.done.deleted');

                return $this->redirectToRoute('platform_tenants', status: Response::HTTP_SEE_OTHER);
            default:
                return $this->createAdministrator($request, $account, $tenant);
        }
        $this->addFlash('success', 'platform.tenants.done.'.$action);

        return $this->redirectToRoute('platform_tenant', ['id' => $tenant->id()->value], Response::HTTP_SEE_OTHER);
    }

    /**
     * The first (or, after all were lost, a new) local tenant administrator,
     * who sets password and second factor with the activation code
     * (ADR 0023). Only while the tenant has no active administrator: a
     * platform administrator must not make themselves administrator of a
     * running tenant through the browser (ADR 0028).
     */
    private function createAdministrator(Request $request, AuthenticatedAccount $account, Tenant $tenant): Response
    {
        if (!$tenant->isActive()) {
            return $this->detail($request, $account, $tenant, 'platform.tenants.error.disabled');
        }
        if ([] !== array_filter($this->overview->administrators($tenant), static fn (array $admin): bool => $admin['active'])) {
            return $this->detail($request, $account, $this->tenantOr404($tenant->id()->value), 'platform.tenants.error.has_admin');
        }
        $username = self::field($request, 'username', 200);
        $displayName = self::field($request, 'display_name', 200);
        $actor = self::actor($account);
        $tenantId = $tenant->id();
        try {
            // actingAs: the administrator group's records name the platform administrator too.
            $code = $this->actors->actingAs($actor, fn (): string => $this->context->runAs($tenantId, fn (): string => $this->users->create($username, $displayName, TenantRole::TenantAdmin, $actor)[1]));
        } catch (UserAdministrationRefused $e) {
            return $this->refused($request, $account, $tenantId, 'settings.users.error.'.$e->reason);
        } catch (\InvalidArgumentException) {
            return $this->refused($request, $account, $tenantId, 'settings.users.error.username');
        }

        return $this->page('platform/tenant_admin_code.html.twig', [
            'tenant' => $this->tenantOr404($tenantId->value),
            'account' => $this->tenantOr404($tenantId->value)->prefix()->value.'\\'.$username,
            'code' => $code,
        ]);
    }

    /**
     * After a refused creation; a lost unique-key race closes the entity
     * manager, so the page cannot be rendered from entities then.
     */
    private function refused(Request $request, AuthenticatedAccount $account, TenantId $tenantId, string $error): Response
    {
        if (!$this->entityManager->isOpen()) {
            $this->addFlash('error', $error);

            return $this->redirectToRoute('platform_tenant', ['id' => $tenantId->value], Response::HTTP_SEE_OTHER);
        }

        return $this->detail($request, $account, $this->tenantOr404($tenantId->value), $error);
    }

    private function detail(Request $request, AuthenticatedAccount $account, Tenant $tenant, ?string $error): Response
    {
        $administrators = $this->overview->administrators($tenant);
        // Reading the administrators switched the tenant context, which clears the entity manager.
        $tenant = $this->tenantOr404($tenant->id()->value);

        return $this->page('platform/tenant.html.twig', [
            'tenant' => $tenant,
            'administrators' => $administrators,
            'may_add_admin' => $tenant->isActive() && [] === array_filter($administrators, static fn (array $admin): bool => $admin['active']),
            'users' => $this->overview->userCounts()[$tenant->id()->value] ?? 0,
            'error' => $error,
            'step_up_needed' => $this->stepUpNeeded($request, $account),
        ], null === $error ? Response::HTTP_OK : Response::HTTP_UNPROCESSABLE_ENTITY);
    }

    private function createPage(Request $request, AuthenticatedAccount $account, string $prefix, string $name, ?string $error): Response
    {
        return $this->page('platform/tenant_new.html.twig', [
            'prefix' => $prefix,
            'name' => $name,
            'visibility' => $this->defaultVisibility(),
            'error' => $error,
            'step_up_needed' => $this->stepUpNeeded($request, $account),
        ], null === $error ? Response::HTTP_OK : Response::HTTP_UNPROCESSABLE_ENTITY);
    }

    private function defaultVisibility(): AdminVisibility
    {
        return AdminVisibility::tryFrom($this->settings->get(PlatformSettings::ADMIN_VISIBILITY_DEFAULT) ?? '') ?? AdminVisibility::Deny;
    }

    private function tenantOr404(string $id): Tenant
    {
        try {
            $tenant = $this->tenants->find(TenantId::fromString($id));
        } catch (\InvalidArgumentException) {
            $tenant = null;
        }

        return $tenant ?? throw $this->createNotFoundException();
    }
}
