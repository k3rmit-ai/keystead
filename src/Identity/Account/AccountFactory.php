<?php

declare(strict_types=1);

namespace Keystead\Identity\Account;

use Doctrine\DBAL\Exception\UniqueConstraintViolationException;
use Doctrine\ORM\EntityManagerInterface;
use Keystead\Audit\Actor;
use Keystead\Audit\AuditTrail;
use Keystead\Identity\Group\AdministratorGroup;
use Keystead\Identity\Password\PasswordHasher;
use Keystead\Identity\Password\PasswordPolicy;
use Keystead\Identity\Password\PasswordRules;
use Keystead\Identity\Principal\PrincipalKeys;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\Tenant;
use Psr\Clock\ClockInterface;

/**
 * Creates local accounts from the command line: checks the password
 * policy, hashes, stores and audits in one transaction, and issues the
 * second-factor setup code for administrators.
 */
final readonly class AccountFactory
{
    public function __construct(
        private EntityManagerInterface $entityManager,
        private PasswordHasher $passwords,
        private AuditTrail $trail,
        private TenantContext $context,
        private ClockInterface $clock,
        private PrincipalKeys $principalKeys,
        private AdministratorGroup $administrators,
    ) {
    }

    /**
     * @param bool $emergencyAccess the administrator can always sign in locally (tenant administrators only)
     *
     * @return array{TenantUser, ?string} the user and its setup code (administrators only)
     *
     * @throws \InvalidArgumentException for an invalid name or a password the policy refuses
     * @throws AccountExists
     */
    public function createTenantUser(Tenant $tenant, string $username, string $displayName, #[\SensitiveParameter] string $password, TenantRole $role, bool $emergencyAccess = false): array
    {
        self::checkPassword($password, $username, $tenant->signInPolicy()->minPasswordLength, PasswordRules::contextWords($tenant));
        $now = $this->clock->now();
        $user = new TenantUser($tenant->id(), $username, '' === trim($displayName) ? $username : $displayName, $this->passwords->hash($password), $role, $now);
        if ($emergencyAccess) {
            $user->grantEmergencyAccess();
        }
        $code = $role->requiresSecondFactor() ? $user->issueSetupCode($now) : null;

        $this->context->runAs($tenant->id(), fn () => $this->store($user, function () use ($user, $role): void {
            $this->principalKeys->ensureFor($user);
            $this->trail->recordTenantEvent('account.created', Actor::cli(), ['role' => $role->value, 'username' => $user->username(), 'emergency_access' => $user->hasEmergencyAccess()], 'user', $user->id());
        }));
        if (TenantRole::TenantAdmin === $role) {
            $this->context->runAs($tenant->id(), fn () => $this->administrators->synchronise());
        }

        return [$user, $code];
    }

    /**
     * @return array{PlatformAdmin, string} the administrator and its setup code
     *
     * @throws \InvalidArgumentException
     * @throws AccountExists
     */
    public function createPlatformAdmin(string $username, string $displayName, #[\SensitiveParameter] string $password): array
    {
        self::checkPassword($password, $username);
        $now = $this->clock->now();
        $admin = new PlatformAdmin($username, '' === trim($displayName) ? $username : $displayName, $this->passwords->hash($password), $now);
        $code = $admin->issueSetupCode($now);

        $this->store($admin, function () use ($admin): void {
            $this->trail->recordPlatformEvent('platform_admin.created', Actor::cli(), ['role' => 'platform_admin', 'username' => $admin->username()], 'platform_admin', $admin->id());
        });

        return [$admin, $code];
    }

    private function store(Account $account, callable $audit): void
    {
        $class = $account::class;
        if (null !== $this->entityManager->getRepository($class)->findOneBy(['usernameCanonical' => Account::canonical($account->username())])) {
            throw new AccountExists();
        }
        try {
            $this->entityManager->wrapInTransaction(function () use ($account, $audit): void {
                $this->entityManager->persist($account);
                $this->entityManager->flush();
                $audit();
            });
        } catch (UniqueConstraintViolationException $e) {
            throw new AccountExists(previous: $e);
        }
    }

    /**
     * @param list<string> $contextWords
     */
    private static function checkPassword(#[\SensitiveParameter] string $password, string $username, int $minLength = PasswordPolicy::MIN_LENGTH, array $contextWords = []): void
    {
        $problem = PasswordPolicy::problem($password, $username, $minLength, $contextWords);
        if (null !== $problem) {
            throw new \InvalidArgumentException($problem);
        }
    }
}
