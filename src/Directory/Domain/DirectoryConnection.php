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
class DirectoryConnection implements TenantOwned, SynchronisedDirectory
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

    /** Up to this many departures per synchronisation are always allowed. */
    public const int MIN_DEPARTURES = 3;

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

    /** Where groups are searched; null: below the base DN. */
    #[ORM\Column(length: self::MAX_DN_LENGTH, nullable: true)]
    private ?string $groupBaseDn = null;

    #[ORM\Column(length: self::MAX_FILTER_LENGTH, options: ['default' => '(objectClass=group)'])]
    private string $groupFilter;

    #[ORM\Column(length: 64, options: ['default' => 'cn'])]
    private string $groupNameAttribute;

    #[ORM\Column(length: 16, enumType: MembershipLookup::class, options: ['default' => 'ad_nested'])]
    private MembershipLookup $membershipLookup;

    /** For MembershipLookup::MemberDn: member or uniqueMember. */
    #[ORM\Column(length: 64, options: ['default' => 'member'])]
    private string $memberAttribute;

    /**
     * The synchronisation stops without changing anything when more than
     * this share of the directory accounts would lose access at once (at
     * least MIN_DEPARTURES are always allowed).
     */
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
        $this->groupFilter = $defaults['group_filter'];
        $this->groupNameAttribute = 'cn';
        $this->membershipLookup = $defaults['membership'];
        $this->memberAttribute = 'member';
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
     * @return array{user_filter: string, login: string, display_name: string, email: string, id: string, group_filter: string, membership: MembershipLookup}
     */
    public static function defaults(AuthSource $type): array
    {
        return AuthSource::ActiveDirectory === $type
            ? ['user_filter' => '(&(objectCategory=person)(objectClass=user))', 'login' => 'sAMAccountName', 'display_name' => 'displayName', 'email' => 'mail', 'id' => 'objectGUID',
                'group_filter' => '(objectClass=group)', 'membership' => MembershipLookup::ActiveDirectory]
            : ['user_filter' => '(objectClass=inetOrgPerson)', 'login' => 'uid', 'display_name' => 'displayName', 'email' => 'mail', 'id' => 'entryUUID',
                'group_filter' => '(|(objectClass=groupOfNames)(objectClass=groupOfUniqueNames)(objectClass=posixGroup))', 'membership' => MembershipLookup::MemberDn];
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
        $this->userFilter = self::validFilter($userFilter, 'user filter');
        $this->loginAttribute = self::validAttribute($loginAttribute);
        $this->displayNameAttribute = self::validAttribute($displayNameAttribute);
        $this->emailAttribute = self::validAttribute($emailAttribute);
        $this->idAttribute = self::validIdAttribute($idAttribute);
        $this->updatedAt = $now;
    }

    public function changeGroupSearch(?string $groupBaseDn, string $groupFilter, string $groupNameAttribute, MembershipLookup $lookup, string $memberAttribute, \DateTimeImmutable $now): void
    {
        if (MembershipLookup::ActiveDirectory === $lookup && !$this->isActiveDirectory()) {
            throw new \InvalidArgumentException('Nested group lookup through the matching rule in chain needs Active Directory.');
        }
        $groupBaseDn = null === $groupBaseDn || '' === trim($groupBaseDn) ? null : self::validDn($groupBaseDn, 'group base DN');
        $this->groupBaseDn = $groupBaseDn;
        $this->groupFilter = self::validFilter($groupFilter, 'group filter');
        $this->groupNameAttribute = self::validAttribute($groupNameAttribute);
        $this->membershipLookup = $lookup;
        $this->memberAttribute = self::validAttribute($memberAttribute);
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

    /**
     * How many directory accounts may lose access in one synchronisation.
     */
    public function maxDepartures(int $directoryAccounts): int
    {
        return max(self::MIN_DEPARTURES, intdiv($directoryAccounts * $this->maxDeparturePercent, 100));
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

    public function groupBaseDn(): string
    {
        return $this->groupBaseDn ?? $this->baseDn;
    }

    public function hasOwnGroupBaseDn(): bool
    {
        return null !== $this->groupBaseDn;
    }

    public function groupFilter(): string
    {
        return $this->groupFilter;
    }

    public function groupNameAttribute(): string
    {
        return $this->groupNameAttribute;
    }

    public function membershipLookup(): MembershipLookup
    {
        return $this->membershipLookup;
    }

    public function memberAttribute(): string
    {
        return $this->memberAttribute;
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

    private static function validFilter(string $filter, string $what): string
    {
        $filter = trim($filter);
        if ('' === $filter || \strlen($filter) > self::MAX_FILTER_LENGTH || !str_starts_with($filter, '(') || !str_ends_with($filter, ')')
            || 1 === preg_match('/[\x00-\x1F\x7F]/', $filter)) {
            throw new \InvalidArgumentException(\sprintf('The %s is an LDAP filter in parentheses, for example (objectClass=inetOrgPerson).', $what));
        }
        $depth = 0;
        foreach (str_split($filter) as $char) {
            $depth += '(' === $char ? 1 : (')' === $char ? -1 : 0);
            if ($depth < 0) {
                break;
            }
        }
        if (0 !== $depth) {
            throw new \InvalidArgumentException(\sprintf('The parentheses of the %s do not match.', $what));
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
