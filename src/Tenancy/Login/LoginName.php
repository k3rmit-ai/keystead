<?php

declare(strict_types=1);

namespace Keystead\Tenancy\Login;

use Keystead\Tenancy\Domain\InvalidTenantPrefix;
use Keystead\Tenancy\Domain\TenantPrefix;

/**
 * A tenant login in the form `PREFIX\user`. The prefix selects the tenant;
 * the user name is matched within that tenant without regard to case.
 */
final readonly class LoginName
{
    /** Longest user name accepted; sAMAccountName allows 20, UPN-like local names more. */
    public const int MAX_USERNAME_LENGTH = 256;

    private function __construct(
        public TenantPrefix $prefix,
        public string $username,
    ) {
    }

    /**
     * @throws InvalidLoginName
     */
    public static function parse(string $login): self
    {
        $parts = explode('\\', $login);
        if (2 !== \count($parts)) {
            throw new InvalidLoginName('Sign in as DOMAIN\username.');
        }
        [$prefix, $username] = $parts;

        if ('' === $username || !mb_check_encoding($username, 'UTF-8') || mb_strlen($username) > self::MAX_USERNAME_LENGTH
            || 0 !== preg_match('/[\p{Cc}\p{Zl}\p{Zp}]/u', $username) || trim($username) !== $username) {
            throw new InvalidLoginName('Sign in as DOMAIN\username.');
        }

        try {
            return new self(TenantPrefix::fromString($prefix), $username);
        } catch (InvalidTenantPrefix $e) {
            throw new InvalidLoginName('Sign in as DOMAIN\username.', 0, $e);
        }
    }

    public function __toString(): string
    {
        return $this->prefix->value.'\\'.$this->username;
    }
}
