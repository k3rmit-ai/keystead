<?php

declare(strict_types=1);

namespace Keystead\Tenancy\Domain;

/**
 * The login prefix of a tenant: the NetBIOS domain name in `PREFIX\user`.
 *
 * Prefixes are compared without regard to case, so they are stored in upper
 * case. The character set is a conservative subset of what NetBIOS allows
 * (letters, digits, dot, hyphen, underscore; at most 15 characters, starting
 * with a letter or digit), which keeps prefixes safe in logs, URLs and LDAP.
 */
final readonly class TenantPrefix implements \Stringable
{
    public const int MAX_LENGTH = 15;

    private function __construct(public string $value)
    {
    }

    /**
     * @throws InvalidTenantPrefix
     */
    public static function fromString(string $value): self
    {
        if (1 !== preg_match('/^[A-Za-z0-9][A-Za-z0-9._-]{0,14}$/D', $value)) {
            throw new InvalidTenantPrefix('A tenant prefix has 1 to 15 characters: letters A-Z, digits, ".", "-" or "_", starting with a letter or digit.');
        }

        return new self(strtoupper($value));
    }

    public function equals(self $other): bool
    {
        return $this->value === $other->value;
    }

    public function __toString(): string
    {
        return $this->value;
    }
}
