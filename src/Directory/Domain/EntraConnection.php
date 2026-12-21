<?php

declare(strict_types=1);

namespace Keystead\Directory\Domain;

use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;
use Keystead\Tenancy\Domain\TenantId;
use Keystead\Tenancy\Domain\TenantOwned;
use Symfony\Component\Uid\Uuid;

/**
 * A tenant's Microsoft Entra ID (ADR 0026): one app registration in the
 * customer's own Entra tenant, single-tenant only. The private key or
 * client secret is stored encrypted with the tenant key (EntraConnections);
 * the certificate itself is public.
 */
#[ORM\Entity]
#[ORM\Table(name: 'entra_connections')]
#[ORM\UniqueConstraint(name: 'uniq_entra_connections_tenant', columns: ['tenant_id'])]
class EntraConnection implements TenantOwned, SynchronisedDirectory
{
    public const int MAX_PEM_LENGTH = 65536;
    /** Warn this long before the certificate or secret expires. */
    public const int EXPIRY_WARNING_DAYS = 30;

    #[ORM\Id]
    #[ORM\Column(type: Types::GUID)]
    private string $id;

    #[ORM\Column(type: Types::GUID)]
    private string $tenantId;

    /** The customer's Entra tenant (directory) id. */
    #[ORM\Column(type: Types::GUID)]
    private string $entraTenantId;

    /** The app registration's application (client) id. */
    #[ORM\Column(type: Types::GUID)]
    private string $clientId;

    #[ORM\Column(length: 16, enumType: EntraCloud::class)]
    private EntraCloud $cloud;

    #[ORM\Column(length: 16, enumType: EntraCredential::class)]
    private EntraCredential $credentialType;

    /** Encrypted private key (PEM) or client secret; see EntraConnections. */
    #[ORM\Column(type: Types::TEXT)]
    private string $credential = '';

    #[ORM\Column]
    private int $credentialKeyVersion = 0;

    /** The certificate (PEM) for a private key. */
    #[ORM\Column(type: Types::TEXT, nullable: true)]
    private ?string $certificate = null;

    #[ORM\Column(type: Types::DATETIME_IMMUTABLE, nullable: true)]
    private ?\DateTimeImmutable $credentialExpiresAt = null;

    #[ORM\Column(type: Types::SMALLINT, options: ['default' => 10])]
    private int $maxDeparturePercent = 10;

    #[ORM\Column(type: Types::DATETIME_IMMUTABLE, nullable: true)]
    private ?\DateTimeImmutable $lastSyncAt = null;

    #[ORM\Column(length: 16, nullable: true)]
    private ?string $lastSyncStatus = null;

    /** @var array<string, int|string>|null */
    #[ORM\Column(type: Types::JSON, nullable: true)]
    private ?array $lastSyncSummary = null;

    #[ORM\Column(type: Types::DATETIME_IMMUTABLE)]
    private \DateTimeImmutable $updatedAt;

    public function __construct(TenantId $tenantId, string $entraTenantId, string $clientId, EntraCloud $cloud, \DateTimeImmutable $now)
    {
        $this->id = Uuid::v7()->toRfc4122();
        $this->tenantId = $tenantId->value;
        $this->entraTenantId = '';
        $this->clientId = '';
        $this->cloud = $cloud;
        $this->credentialType = EntraCredential::Certificate;
        $this->updatedAt = $now;
        $this->changeApp($entraTenantId, $clientId, $cloud, $now);
    }

    /**
     * Only a specific Entra tenant: multi-tenant endpoints such as "common"
     * or "organizations" would accept people from any organization.
     */
    public function changeApp(string $entraTenantId, string $clientId, EntraCloud $cloud, \DateTimeImmutable $now): void
    {
        $this->entraTenantId = self::guid($entraTenantId, 'Entra tenant id');
        $this->clientId = self::guid($clientId, 'application (client) id');
        $this->cloud = $cloud;
        $this->updatedAt = $now;
    }

    /**
     * @internal EntraConnections stores the encrypted credential
     */
    public function storeCredential(EntraCredential $type, string $ciphertext, int $keyVersion, ?string $certificate, ?\DateTimeImmutable $expiresAt, \DateTimeImmutable $now): void
    {
        if (EntraCredential::Certificate === $type && null === $certificate) {
            throw new \InvalidArgumentException('A private key needs its certificate.');
        }
        $this->credentialType = $type;
        $this->credential = $ciphertext;
        $this->credentialKeyVersion = $keyVersion;
        $this->certificate = EntraCredential::Certificate === $type ? $certificate : null;
        $this->credentialExpiresAt = $expiresAt;
        $this->updatedAt = $now;
    }

    public function changeDepartureLimit(int $percent, \DateTimeImmutable $now): void
    {
        if ($percent < 1 || $percent > 100) {
            throw new \InvalidArgumentException('The departure limit is between 1 and 100 percent.');
        }
        $this->maxDeparturePercent = $percent;
        $this->updatedAt = $now;
    }

    public function maxDepartures(int $directoryAccounts): int
    {
        return max(DirectoryConnection::MIN_DEPARTURES, intdiv($directoryAccounts * $this->maxDeparturePercent, 100));
    }

    /**
     * @param array<string, int|string> $summary
     */
    public function recordSync(string $status, array $summary, \DateTimeImmutable $now): void
    {
        $this->lastSyncAt = $now;
        $this->lastSyncStatus = $status;
        $this->lastSyncSummary = $summary;
    }

    public function id(): string
    {
        return $this->id;
    }

    public function tenantId(): TenantId
    {
        return TenantId::fromString($this->tenantId);
    }

    public function entraTenantId(): string
    {
        return $this->entraTenantId;
    }

    public function clientId(): string
    {
        return $this->clientId;
    }

    public function cloud(): EntraCloud
    {
        return $this->cloud;
    }

    public function credentialType(): EntraCredential
    {
        return $this->credentialType;
    }

    public function encryptedCredential(): string
    {
        return $this->credential;
    }

    public function credentialKeyVersion(): int
    {
        return $this->credentialKeyVersion;
    }

    public function certificate(): ?string
    {
        return $this->certificate;
    }

    public function credentialExpiresAt(): ?\DateTimeImmutable
    {
        return $this->credentialExpiresAt;
    }

    /**
     * Whether the credential has expired or expires within EXPIRY_WARNING_DAYS.
     */
    public function credentialExpiresSoon(\DateTimeImmutable $now): bool
    {
        return null !== $this->credentialExpiresAt && $this->credentialExpiresAt <= $now->modify('+'.self::EXPIRY_WARNING_DAYS.' days');
    }

    public function maxDeparturePercent(): int
    {
        return $this->maxDeparturePercent;
    }

    public function lastSyncAt(): ?\DateTimeImmutable
    {
        return $this->lastSyncAt;
    }

    public function lastSyncStatus(): ?string
    {
        return $this->lastSyncStatus;
    }

    /**
     * @return array<string, int|string>
     */
    public function lastSyncSummary(): array
    {
        return $this->lastSyncSummary ?? [];
    }

    public function updatedAt(): \DateTimeImmutable
    {
        return $this->updatedAt;
    }

    /** The issuer of ID tokens for this Entra tenant. */
    public function issuer(): string
    {
        return \sprintf('https://%s/%s/v2.0', $this->cloud->loginHost(), $this->entraTenantId);
    }

    public function authorizeUrl(): string
    {
        return \sprintf('https://%s/%s/oauth2/v2.0/authorize', $this->cloud->loginHost(), $this->entraTenantId);
    }

    public function tokenUrl(): string
    {
        return \sprintf('https://%s/%s/oauth2/v2.0/token', $this->cloud->loginHost(), $this->entraTenantId);
    }

    public function keysUrl(): string
    {
        return \sprintf('https://%s/%s/discovery/v2.0/keys', $this->cloud->loginHost(), $this->entraTenantId);
    }

    public function graphUrl(string $path): string
    {
        return \sprintf('https://%s/v1.0/%s', $this->cloud->graphHost(), ltrim($path, '/'));
    }

    public function graphScope(): string
    {
        return \sprintf('https://%s/.default', $this->cloud->graphHost());
    }

    private static function guid(string $value, string $what): string
    {
        $value = strtolower(trim($value));
        if (1 !== preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/D', $value)) {
            throw new \InvalidArgumentException(\sprintf('The %s is a GUID such as 00000000-0000-0000-0000-000000000000 (not "common", "organizations" or a domain name).', $what));
        }

        return $value;
    }
}
