<?php

declare(strict_types=1);

namespace Keystead\Send\Domain;

use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;
use Keystead\Identity\Account\TenantUser;
use Keystead\Tenancy\Domain\TenantId;
use Keystead\Tenancy\Domain\TenantOwned;

/**
 * A text encrypted in the sender's browser for someone outside Keystead
 * (ADR 0038). The server holds the ciphertext, the salt and a hash of the
 * access value; the link key stays in the URL fragment. The row is deleted
 * after the last view, on expiry or when the sender revokes it.
 */
#[ORM\Entity]
#[ORM\Table(name: 'secure_sends')]
#[ORM\Index(name: 'idx_secure_sends_expires', columns: ['tenant_id', 'expires_at'])]
class SecureSend implements TenantOwned
{
    public const int MAX_LABEL_LENGTH = 100;
    public const int MAX_VIEWS = 10;
    /** base64url of 1 version byte, 12 bytes nonce, 64 KiB text and the 16-byte tag. */
    public const int MAX_PAYLOAD_LENGTH = 87_436;

    /** 128 random bits, base64url: the link names the send by it. */
    #[ORM\Id]
    #[ORM\Column(length: 22)]
    private string $id;

    #[ORM\Column(type: Types::GUID)]
    private string $tenantId;

    #[ORM\ManyToOne(targetEntity: TenantUser::class)]
    #[ORM\JoinColumn(nullable: false, onDelete: 'CASCADE')]
    private TenantUser $sender;

    /** Shown to the sender only, not encrypted. */
    #[ORM\Column(length: self::MAX_LABEL_LENGTH)]
    private string $label;

    #[ORM\Column(length: 22)]
    private string $salt;

    /** SHA-256 (hex) of the access value derived in the browser. */
    #[ORM\Column(length: 64)]
    private string $accessHash;

    #[ORM\Column(type: Types::TEXT)]
    private string $payload;

    #[ORM\Column]
    private bool $passwordProtected;

    #[ORM\Column(type: Types::SMALLINT)]
    private int $viewsLeft;

    #[ORM\Column(type: Types::SMALLINT)]
    private int $maxViews;

    #[ORM\Column(type: Types::DATETIME_IMMUTABLE)]
    private \DateTimeImmutable $createdAt;

    #[ORM\Column(type: Types::DATETIME_IMMUTABLE)]
    private \DateTimeImmutable $expiresAt;

    public function __construct(TenantUser $sender, string $label, string $salt, string $access, string $payload, bool $passwordProtected, int $maxViews, \DateTimeImmutable $now, \DateTimeImmutable $expiresAt)
    {
        $this->id = rtrim(strtr(base64_encode(random_bytes(16)), '+/', '-_'), '=');
        $this->tenantId = $sender->tenantId()->value;
        $this->sender = $sender;
        $this->label = mb_substr(trim(preg_replace('/[\x00-\x1F\x7F]+/u', ' ', $label) ?? ''), 0, self::MAX_LABEL_LENGTH);
        $this->salt = $salt;
        $this->accessHash = self::hashAccess($access);
        $this->payload = $payload;
        $this->passwordProtected = $passwordProtected;
        $this->maxViews = $maxViews;
        $this->viewsLeft = $maxViews;
        $this->createdAt = $now;
        $this->expiresAt = $expiresAt;
    }

    public static function hashAccess(string $access): string
    {
        return hash('sha256', $access);
    }

    public function id(): string
    {
        return $this->id;
    }

    public function tenantId(): TenantId
    {
        return TenantId::fromString($this->tenantId);
    }

    public function sender(): TenantUser
    {
        return $this->sender;
    }

    public function label(): string
    {
        return $this->label;
    }

    public function salt(): string
    {
        return $this->salt;
    }

    public function accessMatches(string $access): bool
    {
        return hash_equals($this->accessHash, self::hashAccess($access));
    }

    public function payload(): string
    {
        return $this->payload;
    }

    public function isPasswordProtected(): bool
    {
        return $this->passwordProtected;
    }

    public function viewsLeft(): int
    {
        return $this->viewsLeft;
    }

    /**
     * @return int the views left
     */
    public function countView(): int
    {
        if ($this->viewsLeft < 1) {
            throw new \LogicException('No views left.');
        }

        return --$this->viewsLeft;
    }

    public function maxViews(): int
    {
        return $this->maxViews;
    }

    public function createdAt(): \DateTimeImmutable
    {
        return $this->createdAt;
    }

    public function expiresAt(): \DateTimeImmutable
    {
        return $this->expiresAt;
    }

    public function isExpired(\DateTimeImmutable $now): bool
    {
        return $now >= $this->expiresAt;
    }
}
