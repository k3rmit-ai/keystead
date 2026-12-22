<?php

declare(strict_types=1);

namespace Keystead\Tests\Unit\Identity;

use Keystead\Identity\Account\Account;
use Keystead\Identity\Account\PlatformAdmin;
use Keystead\Identity\Account\TenantRole;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Password\PasswordHasher;
use Keystead\Identity\Password\PasswordPolicy;
use Keystead\Identity\Totp\RecoveryCodes;
use Keystead\Identity\Totp\TotpVerifier;
use Keystead\Tenancy\Domain\TenantId;
use OTPHP\TOTP;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\Clock\MockClock;

#[CoversClass(Account::class)]
#[CoversClass(TenantUser::class)]
#[CoversClass(PlatformAdmin::class)]
#[CoversClass(TenantRole::class)]
#[CoversClass(PasswordPolicy::class)]
#[CoversClass(PasswordHasher::class)]
#[CoversClass(RecoveryCodes::class)]
#[CoversClass(TotpVerifier::class)]
final class IdentityValuesTest extends TestCase
{
    public function testUserNamesAreComparedCanonically(): void
    {
        self::assertSame('jürgen', Account::canonical('JÜRGEN'));
        self::assertSame(Account::canonical("Ju\u{0308}rgen"), Account::canonical('Jürgen'), 'NFC');
        $user = new TenantUser(TenantId::generate(), 'J.Doe', ' John ', 'hash', TenantRole::User, new \DateTimeImmutable());
        self::assertSame('J.Doe', $user->username());
        self::assertSame('John', $user->displayName());
    }

    #[DataProvider('invalidUsernames')]
    public function testInvalidUserNamesAreRejected(string $username): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new PlatformAdmin($username, 'x', 'hash', new \DateTimeImmutable());
    }

    /** @return iterable<string, array{string}> */
    public static function invalidUsernames(): iterable
    {
        yield 'empty' => [''];
        yield 'backslash' => ['a\\b'];
        yield 'leading space' => [' a'];
        yield 'control' => ["a\x00b"];
        yield 'bidi' => ["a\u{202E}b"];
        yield 'too long' => [str_repeat('a', 257)];
        yield 'colon' => ['a:b'];
    }

    public function testLockoutGrowsAndResets(): void
    {
        $now = new \DateTimeImmutable('2026-12-19 12:00:00');
        $account = new PlatformAdmin('admin', 'Admin', 'hash', $now);
        for ($i = 1; $i < Account::LOCK_THRESHOLD; ++$i) {
            self::assertFalse($account->registerFailure($now));
        }
        self::assertTrue($account->registerFailure($now));
        self::assertTrue($account->isLocked($now));
        self::assertEquals($now->modify('+15 minutes'), $account->lockedUntil());
        self::assertFalse($account->isLocked($now->modify('+16 minutes')));

        for ($i = 0; $i < Account::LOCK_THRESHOLD; ++$i) {
            $account->registerFailure($now);
        }
        self::assertEquals($now->modify('+30 minutes'), $account->lockedUntil(), 'second lock lasts longer');

        for ($i = 0; $i < 2000; ++$i) {
            $account->registerFailure($now);
        }
        self::assertLessThanOrEqual($now->modify('+1 day'), $account->lockedUntil(), 'capped at a day');

        $account->registerSuccess($now);
        self::assertSame(0, $account->failedLogins());
        self::assertFalse($account->isLocked($now));
        self::assertEquals($now, $account->lastLoginAt());
    }

    public function testFailuresExpireAfterAnHour(): void
    {
        $now = new \DateTimeImmutable('2026-12-19 12:00:00');
        $account = new PlatformAdmin('admin', 'Admin', 'hash', $now);
        for ($i = 0; $i < Account::LOCK_THRESHOLD - 1; ++$i) {
            $account->registerFailure($now);
        }
        self::assertFalse($account->registerFailure($now->modify('+61 minutes')), 'old failures no longer count');
        self::assertSame(1, $account->failedLogins());
    }

    public function testSecurityStampEndsSessionsOnlyWhenItMatters(): void
    {
        $user = new TenantUser(TenantId::generate(), 'jdoe', 'John', 'hash', TenantRole::User, new \DateTimeImmutable());
        $stamp = $user->securityStamp();
        self::assertMatchesRegularExpression('/^[0-9a-f]{32}$/', $stamp);

        $user->upgradePasswordHash('rehashed');
        $user->enableTenantSecondFactor('cipher', 1, 1, []);
        $user->registerFailure(new \DateTimeImmutable());
        self::assertSame($stamp, $user->securityStamp(), 'rehash, enrolment and failures keep sessions');

        foreach ([
            static fn () => $user->changePassword('new', new \DateTimeImmutable()),
            static fn () => $user->disableSecondFactor(),
            static fn () => $user->changeRole(TenantRole::Manager),
            static fn () => $user->disable(),
        ] as $change) {
            $change();
            self::assertNotSame($stamp, $user->securityStamp());
            $stamp = $user->securityStamp();
        }
    }

    public function testSetupCodes(): void
    {
        $now = new \DateTimeImmutable('2026-12-19 12:00:00');
        $account = new PlatformAdmin('admin', 'Admin', 'hash', $now);
        self::assertFalse($account->needsSetupCode());
        self::assertFalse($account->checkSetupCode('anything', $now));

        $code = $account->issueSetupCode($now);
        self::assertMatchesRegularExpression('/^[A-Z2-7]{4}(?:-[A-Z2-7]{4}){6}$/', $code);
        self::assertTrue($account->needsSetupCode());
        self::assertTrue($account->checkSetupCode(strtolower(str_replace('-', ' ', $code)), $now));
        self::assertFalse($account->checkSetupCode('00000-00000', $now));
        self::assertFalse($account->checkSetupCode($code, $now->modify('+25 hours')), 'expired');

        $account->clearSetupCode();
        self::assertFalse($account->needsSetupCode());
    }

    public function testTotpStepsAreAcceptedOnlyOnceAndInOrder(): void
    {
        $account = new PlatformAdmin('admin', 'Admin', 'hash', new \DateTimeImmutable());
        $account->enableSecondFactor('cipher', 100, []);

        self::assertFalse($account->acceptTotpStep(100), 'the setup step is used up');
        self::assertFalse($account->acceptTotpStep(99));
        self::assertTrue($account->acceptTotpStep(101));
        self::assertFalse($account->acceptTotpStep(101));
        self::assertTrue($account->hasSecondFactor());

        $account->disableSecondFactor();
        self::assertFalse($account->hasSecondFactor());
        self::assertTrue($account->acceptTotpStep(1));
    }

    public function testRecoveryCodes(): void
    {
        $codes = RecoveryCodes::generate();
        self::assertCount(10, $codes);
        self::assertCount(10, array_unique($codes));
        foreach ($codes as $code) {
            self::assertMatchesRegularExpression('/^[A-Z2-7]{4}(-[A-Z2-7]{4}){6}$/', $code, '140 bits');
            self::assertTrue(RecoveryCodes::looksLikeRecoveryCode(strtolower(str_replace('-', ' ', $code))));
        }
        self::assertFalse(RecoveryCodes::looksLikeRecoveryCode('123456'));
        self::assertTrue(RecoveryCodes::looksLikeRecoveryCode('ABCD-EFGH-IJKL-MNOP'), 'codes issued before 0.5 still work');
        self::assertSame(RecoveryCodes::hash('a', $codes[0]), RecoveryCodes::hash('a', strtolower($codes[0])));
        self::assertNotSame(RecoveryCodes::hash('a', $codes[0]), RecoveryCodes::hash('b', $codes[0]), 'bound to the account');

        $account = new PlatformAdmin('admin', 'Admin', 'hash', new \DateTimeImmutable());
        $account->enableSecondFactor('cipher', 1, array_map(static fn (string $c): string => RecoveryCodes::hash($account->id(), $c), $codes));
        self::assertTrue($account->consumeRecoveryCode(RecoveryCodes::hash($account->id(), $codes[3])));
        self::assertFalse($account->consumeRecoveryCode(RecoveryCodes::hash($account->id(), $codes[3])));
        self::assertFalse($account->consumeRecoveryCode(RecoveryCodes::hash('other', $codes[4])));
        self::assertSame(9, $account->remainingRecoveryCodes());
    }

    public function testTotpVerifierAcceptsOneStepOfDrift(): void
    {
        $clock = new MockClock('2026-12-19 12:00:10');
        $verifier = new TotpVerifier($clock);
        $secret = $verifier->generateSecret();
        self::assertSame(32, \strlen($secret));
        $totp = TOTP::createFromSecret($secret, $clock);
        $now = $clock->now()->getTimestamp();
        $step = intdiv($now, 30);

        self::assertSame($step, $verifier->matchingStep($secret, $totp->at(max(0, $now))));
        self::assertSame($step - 1, $verifier->matchingStep($secret, $totp->at(max(0, $now - 30))));
        self::assertSame($step + 1, $verifier->matchingStep($secret, substr($totp->at(max(0, $now + 30)), 0, 3).' '.substr($totp->at(max(0, $now + 30)), 3)));
        self::assertNull($verifier->matchingStep($secret, $totp->at(max(0, $now - 90))));
        self::assertNull($verifier->matchingStep($secret, 'abcdef'));
        self::assertNull($verifier->matchingStep($secret, '1234567'));
        self::assertStringStartsWith('otpauth://totp/', $verifier->provisioningUri($secret, 'Keystead', 'ACME\\jdoe'));
    }

    #[DataProvider('weakPasswords')]
    public function testPasswordPolicyRejectsWeakPasswords(string $password): void
    {
        self::assertNotNull(PasswordPolicy::problem($password, 'jdoe'));
    }

    /** @return iterable<string, array{string}> */
    public static function weakPasswords(): iterable
    {
        yield 'too short' => ['elevenchars'];
        yield 'too long' => [str_repeat('ab', 65)];
        yield 'one character' => [str_repeat('x', 20)];
        yield 'contains user name' => ['my-JDOE-password'];
        yield 'invalid utf-8' => ["abcdefghijkl\xC3"];
        yield 'common, whatever its case' => ['Qwerty123456'];
        yield 'common keyboard walk' => ['1qaz2wsx3edc'];
    }

    public function testPasswordPolicyAcceptsLongPassphrases(): void
    {
        self::assertNull(PasswordPolicy::problem('correct horse battery staple', 'jdoe'));
        self::assertNull(PasswordPolicy::problem('Pässwörter mit Umlauten 🔑', 'jdoe'));
    }

    public function testHasherUsesArgon2idAndDummyVerification(): void
    {
        $cache = new ArrayAdapter();
        $hasher = new PasswordHasher($cache, 64, 3);
        $hash = $hasher->hash('secret password');

        self::assertStringStartsWith('$argon2id$', $hash);
        self::assertTrue($hasher->verify($hash, 'secret password'));
        self::assertFalse($hasher->verify($hash, 'other'));
        self::assertFalse($hasher->needsRehash($hash));
        self::assertTrue(new PasswordHasher($cache, 128, 3)->needsRehash($hash));
        $hasher->verifyDummy('anything');
        // One dummy hash per parameter set, shared by all instances (requests).
        self::assertSame($hasher->dummyHash(), new PasswordHasher($cache, 64, 3)->dummyHash());
        self::assertNotSame($hasher->dummyHash(), new PasswordHasher($cache, 128, 3)->dummyHash());
        self::assertStringStartsWith('$argon2id$v=19$m=64,t=3', $hasher->dummyHash());
    }

    public function testRolesMapToSecurityRoles(): void
    {
        self::assertContains('ROLE_TENANT_ADMIN', TenantRole::TenantAdmin->securityRoles());
        self::assertTrue(TenantRole::TenantAdmin->requiresSecondFactor());
        self::assertFalse(TenantRole::User->requiresSecondFactor());
        foreach (TenantRole::cases() as $role) {
            self::assertContains('ROLE_TENANT_USER', $role->securityRoles());
        }
    }
}
