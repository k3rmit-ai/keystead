<?php

declare(strict_types=1);

namespace Keystead\Tests\Unit\Identity;

use Keystead\Identity\Account\TenantRole;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Password\PasswordPolicy;
use Keystead\Identity\Security\AuthenticatedAccount;
use Keystead\Identity\Security\LocalSignIn;
use Keystead\Tenancy\Domain\AuthSource;
use Keystead\Tenancy\Domain\SignInPolicy;
use Keystead\Tenancy\Domain\TenantId;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

#[CoversClass(LocalSignIn::class)]
#[CoversClass(SignInPolicy::class)]
#[CoversClass(AuthSource::class)]
#[CoversClass(TenantUser::class)]
final class LocalSignInTest extends TestCase
{
    /**
     * @return iterable<string, array{AuthSource, bool, bool, bool}>
     */
    public static function decisions(): iterable
    {
        // source, extra local accounts, ordinary local account allowed, emergency administrator allowed
        yield 'local' => [AuthSource::Local, false, true, true];
        yield 'local, extra on' => [AuthSource::Local, true, true, true];
        foreach ([AuthSource::ActiveDirectory, AuthSource::Ldap, AuthSource::Entra] as $source) {
            yield $source->value => [$source, false, false, true];
            yield $source->value.', extra on' => [$source, true, true, true];
        }
    }

    #[DataProvider('decisions')]
    public function testDecision(AuthSource $source, bool $extra, bool $userAllowed, bool $emergencyAllowed): void
    {
        $policy = new SignInPolicy($source, $extra);
        $user = self::user(TenantRole::User);
        $admin = self::user(TenantRole::TenantAdmin);
        $admin->grantEmergencyAccess();
        $plainAdmin = self::user(TenantRole::TenantAdmin);

        self::assertSame($userAllowed, LocalSignIn::allows($policy, $user));
        self::assertSame($emergencyAllowed, LocalSignIn::allows($policy, $admin));
        self::assertSame($userAllowed, LocalSignIn::allows($policy, $plainAdmin), 'administrators without emergency access are ordinary local accounts');
    }

    public function testOnlyLocalAdministratorsGetEmergencyAccess(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        self::user(TenantRole::Manager)->grantEmergencyAccess();
    }

    public function testLosingTheAdministratorRoleOrEmergencyAccessEndsSessions(): void
    {
        $admin = self::user(TenantRole::TenantAdmin);
        $admin->grantEmergencyAccess();
        $admin->changeRole(TenantRole::User);
        self::assertFalse($admin->hasEmergencyAccess());

        $other = self::user(TenantRole::TenantAdmin);
        $other->grantEmergencyAccess();
        $stamp = $other->securityStamp();
        $other->revokeEmergencyAccess();
        self::assertNotSame($stamp, $other->securityStamp());
    }

    public function testPolicyValidatesTheMinimumPasswordLength(): void
    {
        self::assertSame(128, new SignInPolicy(minPasswordLength: 128)->minPasswordLength);
        foreach ([11, 129] as $length) {
            try {
                new SignInPolicy(minPasswordLength: $length);
                self::fail((string) $length);
            } catch (\InvalidArgumentException) {
                self::addToAssertionCount(1);
            }
        }
        $policy = new SignInPolicy();
        self::assertTrue($policy->equals($policy->with()));
        self::assertFalse($policy->equals($policy->with(requireSecondFactor: true)));
        self::assertFalse($policy->equals($policy->with(passkeySignIn: true)));
        self::assertSame(['source' => 'local', 'extra_local_accounts' => false, 'require_second_factor' => false, 'min_password_length' => 12, 'passkey_sign_in' => false], $policy->toArray());
    }

    public function testPasswordPolicyHonoursATenantMinimum(): void
    {
        self::assertNull(PasswordPolicy::problem('fifteen chars!!', 'jdoe'));
        self::assertSame('The password needs at least 20 characters.', PasswordPolicy::problem('fifteen chars!!', 'jdoe', 20));
        self::assertNotNull(PasswordPolicy::problem('eleven char', 'jdoe', 4), 'never below the global minimum');
    }

    public function testTenantCanRequireASecondFactor(): void
    {
        $user = self::user(TenantRole::User);
        self::assertFalse(AuthenticatedAccount::forTenantUser($user, 'ACME')->needsSecondFactorSetup());
        self::assertTrue(AuthenticatedAccount::forTenantUser($user, 'ACME', true)->needsSecondFactorSetup());
    }

    private static function user(TenantRole $role): TenantUser
    {
        return new TenantUser(TenantId::generate(), 'u'.bin2hex(random_bytes(3)), 'User', 'hash', $role, new \DateTimeImmutable());
    }
}
