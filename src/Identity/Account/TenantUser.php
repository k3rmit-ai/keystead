<?php

declare(strict_types=1);

namespace Keystead\Identity\Account;

use Doctrine\ORM\Mapping as ORM;
use Keystead\Identity\Directory\DirectoryIdentity;
use Keystead\Tenancy\Domain\TenantId;
use Keystead\Tenancy\Domain\TenantOwned;

/**
 * A user of one tenant. Local accounts have a password here; directory
 * users authenticate against the tenant's directory.
 *
 * Emergency access marks the local administrators who can always sign in
 * locally, even when the tenant signs in through a directory
 * (docs/adr/0022-sign-in-source-per-tenant.md).
 */
#[ORM\Entity]
#[ORM\Table(name: 'users')]
#[ORM\UniqueConstraint(name: 'uniq_users_username', columns: ['tenant_id', 'username_canonical'])]
#[ORM\UniqueConstraint(name: 'uniq_users_external_id', columns: ['tenant_id', 'external_id'])]
class TenantUser extends Account implements TenantOwned
{
    #[ORM\Column(type: 'guid')]
    private string $tenantId;

    #[ORM\Column(length: 16, enumType: TenantRole::class)]
    private TenantRole $role;

    #[ORM\Column(length: 16, enumType: AccountOrigin::class, options: ['default' => 'local'])]
    private AccountOrigin $origin = AccountOrigin::Local;

    #[ORM\Column(options: ['default' => false])]
    private bool $emergencyAccess = false;

    /**
     * The account was created or its password reset by an administrator and
     * waits for its owner to choose a password with the activation code.
     */
    #[ORM\Column(options: ['default' => false])]
    private bool $activationPending = false;

    /** Stable id of a directory account (objectGUID, entryUUID); null for local accounts. */
    #[ORM\Column(length: 64, nullable: true)]
    private ?string $externalId = null;

    #[ORM\Column(length: 254, nullable: true)]
    private ?string $email = null;

    /** When the directory last confirmed this directory account (sign-in or session check). */
    #[ORM\Column(type: 'datetime_immutable', nullable: true)]
    private ?\DateTimeImmutable $directoryCheckedAt = null;

    /** Tenant key version of the encrypted TOTP secret (for key rotation). */
    #[ORM\Column(nullable: true)]
    private ?int $totpKeyVersion = null;

    public function __construct(TenantId $tenantId, string $username, string $displayName, string $passwordHash, TenantRole $role, \DateTimeImmutable $now)
    {
        parent::__construct($username, $displayName, $passwordHash, $now);
        $this->tenantId = $tenantId->value;
        $this->role = $role;
    }

    /**
     * A directory account, created at its first directory sign-in.
     *
     * @param string $unusableHash hash of a random secret: directory accounts have no Keystead password
     */
    public static function fromDirectory(TenantId $tenantId, DirectoryIdentity $identity, string $unusableHash, \DateTimeImmutable $now): self
    {
        $user = new self($tenantId, $identity->username, self::displayNameOf($identity), $unusableHash, TenantRole::User, $now);
        $user->origin = AccountOrigin::Directory;
        $user->externalId = $identity->externalId;
        $user->email = self::emailOf($identity->email);

        return $user;
    }

    /**
     * Takes over name, display name and e-mail address from the directory.
     *
     * @return bool whether anything changed
     */
    public function updateFromDirectory(DirectoryIdentity $identity): bool
    {
        if (AccountOrigin::Directory !== $this->origin || $identity->externalId !== $this->externalId) {
            throw new \LogicException('Not the directory account of this identity.');
        }
        $before = [$this->username, $this->displayName, $this->email];
        $this->rename($identity->username);
        $this->displayName = self::displayNameOf($identity);
        $this->email = self::emailOf($identity->email);

        return $before !== [$this->username, $this->displayName, $this->email];
    }

    public function directoryCheckedAt(): ?\DateTimeImmutable
    {
        return $this->directoryCheckedAt;
    }

    public function markDirectoryChecked(\DateTimeImmutable $at): void
    {
        $this->directoryCheckedAt = $at;
    }

    public function externalId(): ?string
    {
        return $this->externalId;
    }

    public function email(): ?string
    {
        return $this->email;
    }

    public function tenantId(): TenantId
    {
        return TenantId::fromString($this->tenantId);
    }

    public function role(): TenantRole
    {
        return $this->role;
    }

    public function changeRole(TenantRole $role): void
    {
        $this->role = $role;
        if (TenantRole::TenantAdmin !== $role) {
            $this->emergencyAccess = false;
        }
        $this->endSessions();
    }

    public function origin(): AccountOrigin
    {
        return $this->origin;
    }

    public function isLocal(): bool
    {
        return AccountOrigin::Local === $this->origin;
    }

    public function hasEmergencyAccess(): bool
    {
        return $this->emergencyAccess;
    }

    /**
     * Only local tenant administrators can have emergency access.
     */
    public function grantEmergencyAccess(): void
    {
        if (!$this->isLocal() || TenantRole::TenantAdmin !== $this->role) {
            throw new \InvalidArgumentException('Only local tenant administrators can have emergency access.');
        }
        $this->emergencyAccess = true;
    }

    public function revokeEmergencyAccess(): void
    {
        if ($this->emergencyAccess) {
            $this->emergencyAccess = false;
            $this->endSessions();
        }
    }

    public function isActivationPending(): bool
    {
        return $this->activationPending;
    }

    /**
     * Replaces the password with one nobody knows and issues the one-time
     * activation code (valid 24 hours) with which the owner chooses a new
     * password. Ends all sessions. For administrators the same code is also
     * needed to set up the second factor afterwards.
     *
     * @param string $unusableHash hash of a random secret that is thrown away
     */
    public function requireActivation(string $unusableHash, \DateTimeImmutable $now): string
    {
        if (!$this->isLocal()) {
            throw new \LogicException('Directory accounts have no Keystead password.');
        }
        $this->changePassword($unusableHash, $now);
        $this->activationPending = true;

        return $this->issueSetupCode($now);
    }

    /**
     * Sets the password chosen with the activation code. The code stays
     * valid for setting up a required second factor that is not set up yet.
     */
    public function activate(string $passwordHash, \DateTimeImmutable $now): void
    {
        $this->changePassword($passwordHash, $now);
        $this->activationPending = false;
        $this->unlock();
        if ($this->hasSecondFactor() || !$this->role->requiresSecondFactor()) {
            $this->clearSetupCode();
        }
    }

    private static function displayNameOf(DirectoryIdentity $identity): string
    {
        $name = trim((string) preg_replace('/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]+/u', ' ', $identity->displayName));

        return '' === $name ? $identity->username : mb_substr($name, 0, self::MAX_DISPLAY_NAME_LENGTH);
    }

    private static function emailOf(?string $email): ?string
    {
        $email = null === $email ? '' : trim($email);

        return '' !== $email && \strlen($email) <= 254 && false !== filter_var($email, \FILTER_VALIDATE_EMAIL) ? $email : null;
    }

    public function totpKeyVersion(): ?int
    {
        return $this->totpKeyVersion;
    }

    /**
     * @param list<string> $recoveryCodeHashes
     */
    public function enableTenantSecondFactor(string $encryptedSecret, int $keyVersion, int $confirmedStep, array $recoveryCodeHashes): void
    {
        $this->enableSecondFactor($encryptedSecret, $confirmedStep, $recoveryCodeHashes);
        $this->totpKeyVersion = $keyVersion;
    }

    public function disableSecondFactor(): void
    {
        parent::disableSecondFactor();
        $this->totpKeyVersion = null;
    }
}
