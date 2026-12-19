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
            self::assertMatchesRegularExpression('/^[A-Z2-7]{4}(-[A-Z2-7]{4}){3}$/', $code);
            self::assertTrue(RecoveryCodes::looksLikeRecoveryCode(strtolower(str_replace('-', ' ', $code))));
        }
        self::assertFalse(RecoveryCodes::looksLikeRecoveryCode('123456'));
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
    }

    public function testPasswordPolicyAcceptsLongPassphrases(): void
    {
        self::assertNull(PasswordPolicy::problem('correct horse battery staple', 'jdoe'));
        self::assertNull(PasswordPolicy::problem('Pässwörter mit Umlauten 🔑', 'jdoe'));
    }

    public function testHasherUsesArgon2idAndDummyVerification(): void
    {
        $hasher = new PasswordHasher(64, 3);
        $hash = $hasher->hash('secret password');

        self::assertStringStartsWith('$argon2id$', $hash);
        self::assertTrue($hasher->verify($hash, 'secret password'));
        self::assertFalse($hasher->verify($hash, 'other'));
        self::assertFalse($hasher->needsRehash($hash));
        self::assertTrue(new PasswordHasher(128, 3)->needsRehash($hash));
        $hasher->verifyDummy('anything');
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
