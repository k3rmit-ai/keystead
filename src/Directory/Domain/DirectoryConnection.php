<?php

declare(strict_types=1);

namespace Keystead\Directory\Domain;

use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\Mapping as ORM;
use Keystead\Tenancy\Domain\AuthSource;
use Keystead\Tenancy\Domain\TenantId;
use Keystead\Tenancy\Domain\TenantOwned;
use Symfony\Component\Uid\Uuid;

/**
 * A tenant's directory: Active Directory or a generic LDAP server, one per
 * tenant (ADR 0024). Several domain controllers or replicas are tried in
 * order. The service account's password is stored encrypted with the
 * tenant key (DirectoryConnections).
 */
#[ORM\Entity]
#[ORM\Table(name: 'directory_connections')]
#[ORM\UniqueConstraint(name: 'uniq_directory_connections_tenant', columns: ['tenant_id'])]
class DirectoryConnection implements TenantOwned
{
    public const int MAX_HOSTS = 10;
    public const int MAX_DN_LENGTH = 1024;
    public const int MAX_FILTER_LENGTH = 1024;
    public const int MAX_CA_LENGTH = 65536;

    /**
     * Ids the directory server generates and never reuses or lets users
     * change: the only safe keys for which Keystead account a person gets.
     */
    public const array ID_ATTRIBUTES = ['objectGUID', 'entryUUID', 'nsUniqueId', 'ipaUniqueID'];

    #[ORM\Id]
    #[ORM\Column(type: Types::GUID)]
    private string $id;

    #[ORM\Column(type: Types::GUID)]
    private string $tenantId;

    #[ORM\Column(length: 32, enumType: AuthSource::class)]
    private AuthSource $type;

    /** @var list<string> host or host:port, tried in this order */
    #[ORM\Column(type: Types::JSON)]
    private array $hosts;

    #[ORM\Column(length: 16, enumType: TransportSecurity::class)]
    private TransportSecurity $transport;

    /** PEM certificates of the CA(s) that signed the servers' certificates; null: the system's CAs. */
    #[ORM\Column(type: Types::TEXT, nullable: true)]
    private ?string $caCertificates;

    #[ORM\Column(length: self::MAX_DN_LENGTH)]
    private string $bindDn;

    /** Encrypted with the tenant key; see DirectoryConnections. */
    #[ORM\Column(type: Types::TEXT)]
    private string $bindPassword = '';

    /** Tenant key version of $bindPassword (from the ciphertext, for key rotation). */
    #[ORM\Column]
    private int $bindPasswordKeyVersion = 0;

    #[ORM\Column(length: self::MAX_DN_LENGTH)]
    private string $baseDn;

    #[ORM\Column(length: self::MAX_FILTER_LENGTH)]
    private string $userFilter;

    #[ORM\Column(length: 64)]
    private string $loginAttribute;

    #[ORM\Column(length: 64)]
    private string $displayNameAttribute;

    #[ORM\Column(length: 64)]
    private string $emailAttribute;

    #[ORM\Column(length: 64)]
    private string $idAttribute;

    #[ORM\Column(type: Types::SMALLINT)]
    private int $timeoutSeconds;

    #[ORM\Column(type: Types::DATETIME_IMMUTABLE)]
    private \DateTimeImmutable $updatedAt;

    /**
     * @param list<string> $hosts
     */
    public function __construct(TenantId $tenantId, AuthSource $type, array $hosts, TransportSecurity $transport, ?string $caCertificates, string $bindDn, string $baseDn, \DateTimeImmutable $now)
    {
        $this->id = Uuid::v7()->toRfc4122();
        $this->tenantId = $tenantId->value;
        $this->type = self::directoryType($type);
        $defaults = self::defaults($this->type);
        $this->userFilter = $defaults['user_filter'];
        $this->loginAttribute = $defaults['login'];
        $this->displayNameAttribute = $defaults['display_name'];
        $this->emailAttribute = $defaults['email'];
        $this->idAttribute = $defaults['id'];
        $this->timeoutSeconds = 5;
        $this->hosts = [];
        $this->transport = $transport;
        $this->caCertificates = null;
        $this->bindDn = '';
        $this->baseDn = '';
        $this->updatedAt = $now;
        $this->changeServer($hosts, $transport, $caCertificates, $now);
        $this->changeDirectoryNames($bindDn, $baseDn, $now);
    }

    /**
     * @return array{user_filter: string, login: string, display_name: string, email: string, id: string}
     */
    public static function defaults(AuthSource $type): array
    {
        return AuthSource::ActiveDirectory === $type
            ? ['user_filter' => '(&(objectCategory=person)(objectClass=user))', 'login' => 'sAMAccountName', 'display_name' => 'displayName', 'email' => 'mail', 'id' => 'objectGUID']
            : ['user_filter' => '(objectClass=inetOrgPerson)', 'login' => 'uid', 'display_name' => 'displayName', 'email' => 'mail', 'id' => 'entryUUID'];
    }

    /**
     * @param list<string> $hosts
     */
    public function changeServer(array $hosts, TransportSecurity $transport, ?string $caCertificates, \DateTimeImmutable $now): void
    {
        if ([] === $hosts || \count($hosts) > self::MAX_HOSTS) {
            throw new \InvalidArgumentException(\sprintf('Give 1 to %d servers.', self::MAX_HOSTS));
        }
        $valid = [];
        foreach ($hosts as $host) {
            $valid[] = self::validHost($host);
        }
        $this->hosts = array_values(array_unique($valid));
        $this->transport = $transport;
        $this->caCertificates = null === $caCertificates ? null : self::validCertificates($caCertificates);
        $this->updatedAt = $now;
    }

    public function changeDirectoryNames(string $bindDn, string $baseDn, \DateTimeImmutable $now): void
    {
        $this->bindDn = self::validBindDn($bindDn);
        $this->baseDn = self::validDn($baseDn, 'base DN');
        $this->updatedAt = $now;
    }

    public function changeUserSearch(string $userFilter, string $loginAttribute, string $displayNameAttribute, string $emailAttribute, string $idAttribute, \DateTimeImmutable $now): void
    {
        $this->userFilter = self::validFilter($userFilter);
        $this->loginAttribute = self::validAttribute($loginAttribute);
        $this->displayNameAttribute = self::validAttribute($displayNameAttribute);
        $this->emailAttribute = self::validAttribute($emailAttribute);
        $this->idAttribute = self::validIdAttribute($idAttribute);
        $this->updatedAt = $now;
    }

    public function changeTimeout(int $seconds, \DateTimeImmutable $now): void
    {
        if ($seconds < 1 || $seconds > 60) {
            throw new \InvalidArgumentException('The timeout is between 1 and 60 seconds.');
        }
        $this->timeoutSeconds = $seconds;
        $this->updatedAt = $now;
    }

    /**
     * @internal DirectoryConnections stores the ciphertext
     */
    public function storeEncryptedBindPassword(string $ciphertext, int $keyVersion): void
    {
        $this->bindPassword = $ciphertext;
        $this->bindPasswordKeyVersion = $keyVersion;
    }

    public function encryptedBindPassword(): string
    {
        return $this->bindPassword;
    }

    public function bindPasswordKeyVersion(): int
    {
        return $this->bindPasswordKeyVersion;
    }

    public function id(): string
    {
        return $this->id;
    }

    public function tenantId(): TenantId
    {
        return TenantId::fromString($this->tenantId);
    }

    public function type(): AuthSource
    {
        return $this->type;
    }

    public function isActiveDirectory(): bool
    {
        return AuthSource::ActiveDirectory === $this->type;
    }

    /**
     * @return list<array{string, int}> host and port, in order
     */
    public function servers(): array
    {
        $servers = [];
        foreach ($this->hosts as $host) {
            if (1 === preg_match('/^(\[[0-9A-Fa-f:.]+\]|[^:]+)(?::(\d{1,5}))?$/', $host, $m)) {
                $servers[] = [$m[1], isset($m[2]) ? (int) $m[2] : $this->transport->defaultPort()];
            }
        }

        return $servers;
    }

    /**
     * @return list<string>
     */
    public function hosts(): array
    {
        return $this->hosts;
    }

    public function transport(): TransportSecurity
    {
        return $this->transport;
    }

    public function caCertificates(): ?string
    {
        return $this->caCertificates;
    }

    public function bindDn(): string
    {
        return $this->bindDn;
    }

    public function baseDn(): string
    {
        return $this->baseDn;
    }

    public function userFilter(): string
    {
        return $this->userFilter;
    }

    public function loginAttribute(): string
    {
        return $this->loginAttribute;
    }

    public function displayNameAttribute(): string
    {
        return $this->displayNameAttribute;
    }

    public function emailAttribute(): string
    {
        return $this->emailAttribute;
    }

    public function idAttribute(): string
    {
        return $this->idAttribute;
    }

    public function timeoutSeconds(): int
    {
        return $this->timeoutSeconds;
    }

    public function updatedAt(): \DateTimeImmutable
    {
        return $this->updatedAt;
    }

    private static function directoryType(AuthSource $type): AuthSource
    {
        if (AuthSource::ActiveDirectory !== $type && AuthSource::Ldap !== $type) {
            throw new \InvalidArgumentException('A directory connection is for Active Directory or LDAP.');
        }

        return $type;
    }

    private static function validHost(string $host): string
    {
        $host = trim($host);
        if (1 !== preg_match('/^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*|\[[0-9A-Fa-f:.]+\])(?::(\d{1,5}))?$/', $host, $m)
            || \strlen($host) > 260 || (isset($m[1]) && ((int) $m[1] < 1 || (int) $m[1] > 65535))) {
            throw new \InvalidArgumentException(\sprintf('"%s" is not a host name, IPv4 or [IPv6] address with an optional :port.', mb_substr($host, 0, 80)));
        }

        return $host;
    }

    private static function validDn(string $dn, string $what): string
    {
        $dn = trim($dn);
        if ('' === $dn || \strlen($dn) > self::MAX_DN_LENGTH || !mb_check_encoding($dn, 'UTF-8') || 1 === preg_match('/[\x00-\x1F\x7F]/', $dn)
            || false === @ldap_explode_dn($dn, 0)) {
            throw new \InvalidArgumentException(\sprintf('The %s is not a valid distinguished name.', $what));
        }

        return $dn;
    }

    /**
     * A DN or, for Active Directory, also user@domain.
     */
    private static function validBindDn(string $dn): string
    {
        $dn = trim($dn);
        if (1 === preg_match('/^[^\s@,=\\\\]{1,256}@[A-Za-z0-9.-]{1,253}$/', $dn)) {
            return $dn;
        }

        return self::validDn($dn, 'bind DN');
    }

    private static function validFilter(string $filter): string
    {
        $filter = trim($filter);
        if ('' === $filter || \strlen($filter) > self::MAX_FILTER_LENGTH || !str_starts_with($filter, '(') || !str_ends_with($filter, ')')
            || 1 === preg_match('/[\x00-\x1F\x7F]/', $filter)) {
            throw new \InvalidArgumentException('The user filter is an LDAP filter in parentheses, for example (objectClass=inetOrgPerson).');
        }
        $depth = 0;
        foreach (str_split($filter) as $char) {
            $depth += '(' === $char ? 1 : (')' === $char ? -1 : 0);
            if ($depth < 0) {
                break;
            }
        }
        if (0 !== $depth) {
            throw new \InvalidArgumentException('The parentheses of the user filter do not match.');
        }

        return $filter;
    }

    private static function validAttribute(string $name): string
    {
        $name = trim($name);
        if (1 !== preg_match('/^[A-Za-z][A-Za-z0-9-]{0,62}$/D', $name)) {
            throw new \InvalidArgumentException(\sprintf('"%s" is not an LDAP attribute name.', mb_substr($name, 0, 80)));
        }

        return $name;
    }

    private static function validIdAttribute(string $name): string
    {
        foreach (self::ID_ATTRIBUTES as $allowed) {
            if (0 === strcasecmp($allowed, trim($name))) {
                return $allowed;
            }
        }

        throw new \InvalidArgumentException(\sprintf('The id attribute must be generated by the directory and never change: %s.', implode(', ', self::ID_ATTRIBUTES)));
    }

    private static function validCertificates(string $pem): string
    {
        $pem = trim(str_replace("\r\n", "\n", $pem));
        if ('' === $pem || \strlen($pem) > self::MAX_CA_LENGTH
            || 0 === preg_match_all('/-----BEGIN CERTIFICATE-----[A-Za-z0-9+\/=\s]+-----END CERTIFICATE-----/', $pem, $matches)) {
            throw new \InvalidArgumentException('The CA certificates must be PEM ("-----BEGIN CERTIFICATE-----").');
        }
        $certificates = [];
        foreach ($matches[0] as $certificate) {
            if (false === @openssl_x509_read($certificate)) {
                throw new \InvalidArgumentException('A CA certificate cannot be read.');
            }
            $certificates[] = $certificate;
        }

        return implode("\n", $certificates)."\n";
    }
}
