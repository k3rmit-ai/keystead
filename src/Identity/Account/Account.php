<?php

declare(strict_types=1);

namespace Keystead\Identity\Account;

use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;
use Keystead\Identity\Totp\RecoveryCodes;
use Symfony\Component\Uid\Uuid;

/**
 * What tenant users and platform administrators have in common: a user
 * name, an Argon2id password hash, an optional TOTP second factor with
 * recovery codes, and lockout state.
 *
 * The TOTP secret is stored encrypted (see AccountSecrets); recovery codes
 * only as hashes.
 */
#[ORM\MappedSuperclass]
abstract class Account
{
    public const int MAX_USERNAME_LENGTH = 256;
    public const int MAX_DISPLAY_NAME_LENGTH = 190;

    /** Failed sign-ins in a row before the account is locked. */
    public const int LOCK_THRESHOLD = 10;
    public const int LOCK_MINUTES = 15;
    public const int MAX_LOCK_MINUTES = 24 * 60;
    /** Failures older than this no longer count towards a lock. */
    public const int FAILURE_WINDOW_MINUTES = 60;
    /** Display languages a user can choose. */
    public const array LOCALES = ['de', 'en'];

    #[ORM\Id]
    #[ORM\Column(type: Types::GUID)]
    protected string $id;

    #[ORM\Column(length: self::MAX_USERNAME_LENGTH)]
    protected string $username;

    #[ORM\Column(length: self::MAX_USERNAME_LENGTH)]
    protected string $usernameCanonical;

    #[ORM\Column(length: self::MAX_DISPLAY_NAME_LENGTH)]
    protected string $displayName;

    #[ORM\Column(length: 255)]
    protected string $passwordHash;

    #[ORM\Column(length: 16, enumType: AccountStatus::class)]
    protected AccountStatus $status = AccountStatus::Active;

    /** Encrypted TOTP secret; null when no second factor is set up. */
    #[ORM\Column(length: 255, nullable: true)]
    protected ?string $totpSecret = null;

    /** Last accepted TOTP time step; a code is accepted only once. */
    #[ORM\Column(type: Types::BIGINT, nullable: true)]
    protected int|string|null $totpLastStep = null;

    /** JSON list of hashes of unused recovery codes. */
    #[ORM\Column(type: Types::TEXT, nullable: true)]
    protected ?string $recoveryCodes = null;

    #[ORM\Column]
    protected int $failedLogins = 0;

    #[ORM\Column(type: Types::DATETIME_IMMUTABLE, nullable: true)]
    protected ?\DateTimeImmutable $lastFailedLoginAt = null;

    /**
     * Changes whenever existing sessions must end: new password, second
     * factor removed, role or status changed.
     */
    #[ORM\Column(length: 32)]
    protected string $securityStamp;

    /** Hash of the one-time code an administrator needs to set up the second factor. */
    #[ORM\Column(length: 64, nullable: true)]
    protected ?string $setupCodeHash = null;

    #[ORM\Column(type: Types::DATETIME_IMMUTABLE, nullable: true)]
    protected ?\DateTimeImmutable $setupCodeExpiresAt = null;

    #[ORM\Column(type: Types::DATETIME_IMMUTABLE, nullable: true)]
    protected ?\DateTimeImmutable $lockedUntil = null;

    #[ORM\Column(type: Types::DATETIME_IMMUTABLE, nullable: true)]
    protected ?\DateTimeImmutable $lastLoginAt = null;

    #[ORM\Column(type: Types::DATETIME_IMMUTABLE)]
    protected \DateTimeImmutable $createdAt;

    #[ORM\Column(type: Types::DATETIME_IMMUTABLE)]
    protected \DateTimeImmutable $passwordChangedAt;

    /** Chosen display language; null follows the browser. */
    #[ORM\Column(length: 8, nullable: true)]
    protected ?string $locale = null;

    protected function __construct(string $username, string $displayName, string $passwordHash, \DateTimeImmutable $now)
    {
        $this->id = Uuid::v7()->toRfc4122();
        $this->username = self::validUsername($username);
        $this->usernameCanonical = self::canonical($username);
        $this->displayName = self::validDisplayName($displayName);
        $this->passwordHash = $passwordHash;
        $this->createdAt = $now;
        $this->passwordChangedAt = $now;
        $this->securityStamp = bin2hex(random_bytes(16));
    }

    /**
     * The form user names are compared in: Unicode NFC, lower case.
     */
    public static function canonical(string $username): string
    {
        $normalized = \Normalizer::normalize($username, \Normalizer::FORM_C);

        return mb_strtolower(\is_string($normalized) ? $normalized : $username);
    }

    /**
     * Changes the user name (directory accounts follow their directory).
     */
    protected function rename(string $username): void
    {
        $this->username = self::validUsername($username);
        $this->usernameCanonical = self::canonical($username);
    }

    public function id(): string
    {
        return $this->id;
    }

    public function username(): string
    {
        return $this->username;
    }

    public function displayName(): string
    {
        return $this->displayName;
    }

    public function passwordHash(): string
    {
        return $this->passwordHash;
    }

    /**
     * The chosen display language, or null to follow the browser.
     */
    public function locale(): ?string
    {
        return $this->locale;
    }

    /**
     * @param ?string $locale one of LOCALES, or null to follow the browser
     */
    public function chooseLocale(?string $locale): void
    {
        if (null !== $locale && !\in_array($locale, self::LOCALES, true)) {
            throw new \InvalidArgumentException('Unsupported display language.');
        }
        $this->locale = $locale;
    }

    public function securityStamp(): string
    {
        return $this->securityStamp;
    }

    public function endSessions(): void
    {
        $this->securityStamp = bin2hex(random_bytes(16));
    }

    public function isActive(): bool
    {
        return AccountStatus::Active === $this->status;
    }

    public function disable(): void
    {
        $this->status = AccountStatus::Disabled;
        $this->endSessions();
    }

    public function enable(): void
    {
        $this->status = AccountStatus::Active;
    }

    public function changePassword(string $hash, \DateTimeImmutable $now): void
    {
        $this->passwordHash = $hash;
        $this->passwordChangedAt = $now;
        $this->endSessions();
    }

    /**
     * Stores a re-hashed password (new hashing parameters); sessions stay.
     */
    public function upgradePasswordHash(string $hash): void
    {
        $this->passwordHash = $hash;
    }

    public function passwordChangedAt(): \DateTimeImmutable
    {
        return $this->passwordChangedAt;
    }

    public function isLocked(\DateTimeImmutable $now): bool
    {
        return null !== $this->lockedUntil && $this->lockedUntil > $now;
    }

    public function lockedUntil(): ?\DateTimeImmutable
    {
        return $this->lockedUntil;
    }

    public function failedLogins(): int
    {
        return $this->failedLogins;
    }

    /**
     * Counts a failed sign-in. Every LOCK_THRESHOLD failures in a row lock
     * the account, each time for longer (15 min, 30 min, ... up to a day).
     *
     * @return bool whether this failure locked the account
     */
    public function registerFailure(\DateTimeImmutable $now): bool
    {
        if (null !== $this->lastFailedLoginAt && $this->lastFailedLoginAt < $now->modify(\sprintf('-%d minutes', self::FAILURE_WINDOW_MINUTES))) {
            $this->failedLogins = 0;
        }
        $this->lastFailedLoginAt = $now;
        ++$this->failedLogins;
        if (0 !== $this->failedLogins % self::LOCK_THRESHOLD) {
            return false;
        }
        $minutes = min(self::MAX_LOCK_MINUTES, self::LOCK_MINUTES * intdiv($this->failedLogins, self::LOCK_THRESHOLD));
        $this->lockedUntil = $now->modify(\sprintf('+%d minutes', $minutes));

        return true;
    }

    public function registerSuccess(\DateTimeImmutable $now): void
    {
        $this->failedLogins = 0;
        $this->lockedUntil = null;
        $this->lastLoginAt = $now;
    }

    public function unlock(): void
    {
        $this->failedLogins = 0;
        $this->lockedUntil = null;
    }

    public function lastLoginAt(): ?\DateTimeImmutable
    {
        return $this->lastLoginAt;
    }

    public function hasSecondFactor(): bool
    {
        return null !== $this->totpSecret;
    }

    public function encryptedTotpSecret(): ?string
    {
        return $this->totpSecret;
    }

    /**
     * @param list<string> $recoveryCodeHashes
     */
    public function enableSecondFactor(string $encryptedSecret, int $confirmedStep, array $recoveryCodeHashes): void
    {
        $this->totpSecret = $encryptedSecret;
        $this->totpLastStep = $confirmedStep;
        $this->recoveryCodes = json_encode($recoveryCodeHashes, \JSON_THROW_ON_ERROR);
    }

    public function disableSecondFactor(): void
    {
        $this->totpSecret = null;
        $this->totpLastStep = null;
        $this->recoveryCodes = null;
        $this->endSessions();
    }

    public function totpLastStep(): ?int
    {
        return null === $this->totpLastStep ? null : (int) $this->totpLastStep;
    }

    public function encodedRecoveryCodes(): ?string
    {
        return $this->recoveryCodes;
    }

    /**
     * Issues a one-time code (shown once) that the account needs to set up
     * its second factor or, for activation, to choose a password. 140 bits,
     * valid for 24 hours.
     */
    public function issueSetupCode(\DateTimeImmutable $now): string
    {
        $code = RecoveryCodes::random();
        $this->setupCodeHash = self::setupCodeHash($this->id, $code);
        $this->setupCodeExpiresAt = $now->modify('+24 hours');

        return $code;
    }

    public function needsSetupCode(): bool
    {
        return null !== $this->setupCodeHash;
    }

    public function checkSetupCode(#[\SensitiveParameter] string $code, \DateTimeImmutable $now): bool
    {
        if (null === $this->setupCodeHash || null === $this->setupCodeExpiresAt || $this->setupCodeExpiresAt < $now) {
            return false;
        }

        return hash_equals($this->setupCodeHash, self::setupCodeHash($this->id, $code));
    }

    public function clearSetupCode(): void
    {
        $this->setupCodeHash = null;
        $this->setupCodeExpiresAt = null;
    }

    private static function setupCodeHash(string $id, string $code): string
    {
        return hash('sha256', 'keystead-setup-code-v1:'.$id.':'.strtoupper((string) preg_replace('/[\s-]+/', '', $code)));
    }

    /**
     * Accepts a TOTP time step only if it is newer than the last accepted
     * one, so an intercepted code cannot be replayed.
     */
    public function acceptTotpStep(int $step): bool
    {
        if (null !== $this->totpLastStep && $step <= (int) $this->totpLastStep) {
            return false;
        }
        $this->totpLastStep = $step;

        return true;
    }

    /**
     * Uses up a recovery code (given as its hash).
     */
    public function consumeRecoveryCode(string $hash): bool
    {
        $hashes = $this->recoveryCodeHashes();
        foreach ($hashes as $index => $stored) {
            if (hash_equals($stored, $hash)) {
                unset($hashes[$index]);
                $this->recoveryCodes = json_encode(array_values($hashes), \JSON_THROW_ON_ERROR);

                return true;
            }
        }

        return false;
    }

    public function remainingRecoveryCodes(): int
    {
        return \count($this->recoveryCodeHashes());
    }

    /**
     * @internal for key rotation
     */
    public function replaceEncryptedTotpSecret(string $encryptedSecret): void
    {
        $this->totpSecret = $encryptedSecret;
    }

    /**
     * @return list<string>
     */
    private function recoveryCodeHashes(): array
    {
        if (null === $this->recoveryCodes) {
            return [];
        }
        $decoded = json_decode($this->recoveryCodes, true);
        $hashes = [];
        foreach (\is_array($decoded) ? $decoded : [] as $hash) {
            if (\is_string($hash)) {
                $hashes[] = $hash;
            }
        }

        return $hashes;
    }

    private static function validUsername(string $username): string
    {
        if ('' === $username || !mb_check_encoding($username, 'UTF-8') || mb_strlen($username) > self::MAX_USERNAME_LENGTH
            || 0 !== preg_match('/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\\\\:]/u', $username) || trim($username) !== $username) {
            throw new \InvalidArgumentException(\sprintf('A user name has 1 to %d characters, no backslash or colon, no control characters and no leading or trailing spaces.', self::MAX_USERNAME_LENGTH));
        }

        return $username;
    }

    private static function validDisplayName(string $name): string
    {
        $name = trim($name);
        if ('' === $name || !mb_check_encoding($name, 'UTF-8') || mb_strlen($name) > self::MAX_DISPLAY_NAME_LENGTH || 0 !== preg_match('/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u', $name)) {
            throw new \InvalidArgumentException(\sprintf('A display name has 1 to %d characters and no control characters.', self::MAX_DISPLAY_NAME_LENGTH));
        }

        return $name;
    }
}
