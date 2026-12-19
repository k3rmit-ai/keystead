<?php

declare(strict_types=1);

namespace Keystead\Identity\Account;

use Doctrine\ORM\Mapping as ORM;

/**
 * A platform administrator: manages tenants, updates and global settings,
 * never sees tenant data. Signs in at /platform/login without a prefix.
 */
#[ORM\Entity]
#[ORM\Table(name: 'platform_admins')]
#[ORM\UniqueConstraint(name: 'uniq_platform_admins_username', columns: ['username_canonical'])]
class PlatformAdmin extends Account
{
    /** Root key that protects the encrypted TOTP secret (for root key rotation). */
    #[ORM\Column(length: 16, nullable: true)]
    private ?string $totpRootKeyId = null;

    public function __construct(string $username, string $displayName, string $passwordHash, \DateTimeImmutable $now)
    {
        parent::__construct($username, $displayName, $passwordHash, $now);
    }

    public function totpRootKeyId(): ?string
    {
        return $this->totpRootKeyId;
    }

    /**
     * @param list<string> $recoveryCodeHashes
     */
    public function enablePlatformSecondFactor(string $encryptedSecret, string $rootKeyId, int $confirmedStep, array $recoveryCodeHashes): void
    {
        $this->enableSecondFactor($encryptedSecret, $confirmedStep, $recoveryCodeHashes);
        $this->totpRootKeyId = $rootKeyId;
    }

    public function rewrapTotpSecret(string $encryptedSecret, string $rootKeyId): void
    {
        $this->replaceEncryptedTotpSecret($encryptedSecret);
        $this->totpRootKeyId = $rootKeyId;
    }

    public function disableSecondFactor(): void
    {
        parent::disableSecondFactor();
        $this->totpRootKeyId = null;
    }
}
