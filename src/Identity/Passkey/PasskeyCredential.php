<?php

declare(strict_types=1);

namespace Keystead\Identity\Passkey;

use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;
use Keystead\Identity\Account\TenantUser;
use Keystead\Tenancy\Domain\TenantId;
use Keystead\Tenancy\Domain\TenantOwned;
use Symfony\Component\Uid\Uuid;

/**
 * A passkey (WebAuthn credential) of a tenant user, used as second factor
 * (ADR 0035). Only public data: the credential id, the public key and the
 * signature counter.
 */
#[ORM\Entity]
#[ORM\Table(name: 'passkey_credentials')]
#[ORM\UniqueConstraint(name: 'uniq_passkey_credentials_id', columns: ['tenant_id', 'credential_hash'])]
class PasskeyCredential implements TenantOwned
{
    public const int MAX_NAME_LENGTH = 64;
    public const int MAX_PER_USER = 10;

    #[ORM\Id]
    #[ORM\Column(type: Types::GUID)]
    private string $id;

    #[ORM\Column(type: Types::GUID)]
    private string $tenantId;

    #[ORM\ManyToOne(targetEntity: TenantUser::class)]
    #[ORM\JoinColumn(nullable: false, onDelete: 'CASCADE')]
    private TenantUser $user;

    /** base64url of the raw credential id (up to 1023 bytes). */
    #[ORM\Column(type: Types::TEXT)]
    private string $credentialId;

    /** SHA-256 of the raw credential id, for the unique index and lookups. */
    #[ORM\Column(length: 64)]
    private string $credentialHash;

    #[ORM\Column(length: self::MAX_NAME_LENGTH)]
    private string $name;

    /** base64 of the COSE public key. */
    #[ORM\Column(type: Types::TEXT)]
    private string $publicKey;

    /** The rest of the credential record (transports, AAGUID, user handle, flags), JSON. */
    #[ORM\Column(type: Types::TEXT)]
    private string $record;

    #[ORM\Column(type: Types::BIGINT)]
    private string $signCount;

    #[ORM\Column(type: Types::DATETIME_IMMUTABLE)]
    private \DateTimeImmutable $createdAt;

    #[ORM\Column(type: Types::DATETIME_IMMUTABLE, nullable: true)]
    private ?\DateTimeImmutable $lastUsedAt = null;

    public function __construct(TenantUser $user, string $credentialId, string $name, string $publicKey, string $record, int $signCount, \DateTimeImmutable $now)
    {
        $this->id = Uuid::v7()->toRfc4122();
        $this->tenantId = $user->tenantId()->value;
        $this->user = $user;
        $this->credentialId = $credentialId;
        $this->credentialHash = self::hashOf($credentialId);
        $this->name = self::cleanName($name);
        $this->publicKey = $publicKey;
        $this->record = $record;
        $this->signCount = (string) $signCount;
        $this->createdAt = $now;
    }

    /**
     * @param string $credentialId base64url
     */
    public static function hashOf(string $credentialId): string
    {
        return hash('sha256', $credentialId);
    }

    public static function cleanName(string $name): string
    {
        $clean = trim((string) preg_replace('/[\p{Cc}\p{Cf}]+/u', '', mb_check_encoding($name, 'UTF-8') ? $name : ''));
        $clean = mb_substr($clean, 0, self::MAX_NAME_LENGTH);

        return '' === $clean ? 'Passkey' : $clean;
    }

    public function id(): string
    {
        return $this->id;
    }

    public function tenantId(): TenantId
    {
        return TenantId::fromString($this->tenantId);
    }

    public function user(): TenantUser
    {
        return $this->user;
    }

    public function credentialId(): string
    {
        return $this->credentialId;
    }

    public function credentialHash(): string
    {
        return $this->credentialHash;
    }

    public function name(): string
    {
        return $this->name;
    }

    public function publicKey(): string
    {
        return $this->publicKey;
    }

    public function record(): string
    {
        return $this->record;
    }

    public function signCount(): int
    {
        return (int) $this->signCount;
    }

    public function createdAt(): \DateTimeImmutable
    {
        return $this->createdAt;
    }

    public function lastUsedAt(): ?\DateTimeImmutable
    {
        return $this->lastUsedAt;
    }

    public function used(int $signCount, string $record, \DateTimeImmutable $now): void
    {
        $this->signCount = (string) $signCount;
        $this->record = $record;
        $this->lastUsedAt = $now;
    }
}
