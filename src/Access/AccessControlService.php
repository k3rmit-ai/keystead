<?php

declare(strict_types=1);

namespace Keystead\Access;

use Keystead\Identity\Account\TenantRole;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Group\Groups;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\AdminVisibility;
use Keystead\Tenancy\TenantRepository;

/**
 * The one place that decides what a user may do (ADR 0019). Callers
 * describe the folder or item as an AclPath; the rules live in AclResolver.
 */
final readonly class AccessControlService
{
    public function __construct(
        private TenantContext $context,
        private TenantRepository $tenants,
        private Groups $groups,
    ) {
    }

    public function permission(TenantUser $user, AclPath $path): Permission
    {
        return AclResolver::resolve($this->subject($user), $path);
    }

    public function allows(TenantUser $user, AclPath $path, Permission $needed): bool
    {
        return Permission::None !== $needed && $this->permission($user, $path)->atLeast($needed);
    }

    /**
     * Top-level shared folders are created by tenant administrators and
     * managers only.
     */
    public function mayCreateTopLevelFolder(TenantUser $user): bool
    {
        return $this->belongsHere($user) && \in_array($user->role(), [TenantRole::TenantAdmin, TenantRole::Manager], true);
    }

    public function administratorVisibility(): AdminVisibility
    {
        return $this->tenants->find($this->context->current())?->adminVisibility() ?? AdminVisibility::Deny;
    }

    private function subject(TenantUser $user): Subject
    {
        $here = $this->belongsHere($user);

        return new Subject(
            $this->context->current(),
            $user->id(),
            $here ? array_map(static fn ($group): string => $group->id(), $this->groups->groupsOf($user)) : [],
            $here,
            TenantRole::ReadOnly === $user->role(),
            $here && TenantRole::TenantAdmin === $user->role() && AdminVisibility::Allow === $this->administratorVisibility(),
        );
    }

    private function belongsHere(TenantUser $user): bool
    {
        return $user->isActive() && $user->tenantId()->equals($this->context->current());
    }
}
