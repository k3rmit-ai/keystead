<?php

declare(strict_types=1);

namespace Keystead\Tenancy\Domain;

/**
 * How the users of one tenant sign in.
 *
 * - source: local accounts only, or one directory.
 * - extraLocalAccounts: with a directory, whether local accounts other than
 *   the emergency administrators may sign in (off by default).
 * - requireSecondFactor: every user must set up a second factor, not only
 *   the tenant administrators.
 * - minPasswordLength: for new local passwords, never below the global
 *   minimum.
 */
final readonly class SignInPolicy
{
    public const int MIN_PASSWORD_LENGTH = 12;
    public const int MAX_PASSWORD_LENGTH = 128;

    public function __construct(
        public AuthSource $source = AuthSource::Local,
        public bool $extraLocalAccounts = false,
        public bool $requireSecondFactor = false,
        public int $minPasswordLength = self::MIN_PASSWORD_LENGTH,
        /** Accounts with a passkey may sign in with it alone, user verification required (ADR 0037). */
        public bool $passkeySignIn = false,
    ) {
        if ($minPasswordLength < self::MIN_PASSWORD_LENGTH || $minPasswordLength > self::MAX_PASSWORD_LENGTH) {
            throw new \InvalidArgumentException(\sprintf('The minimum password length is between %d and %d.', self::MIN_PASSWORD_LENGTH, self::MAX_PASSWORD_LENGTH));
        }
    }

    public function with(
        ?AuthSource $source = null,
        ?bool $extraLocalAccounts = null,
        ?bool $requireSecondFactor = null,
        ?int $minPasswordLength = null,
        ?bool $passkeySignIn = null,
    ): self {
        return new self(
            $source ?? $this->source,
            $extraLocalAccounts ?? $this->extraLocalAccounts,
            $requireSecondFactor ?? $this->requireSecondFactor,
            $minPasswordLength ?? $this->minPasswordLength,
            $passkeySignIn ?? $this->passkeySignIn,
        );
    }

    public function equals(self $other): bool
    {
        return $this->source === $other->source
            && $this->extraLocalAccounts === $other->extraLocalAccounts
            && $this->requireSecondFactor === $other->requireSecondFactor
            && $this->minPasswordLength === $other->minPasswordLength
            && $this->passkeySignIn === $other->passkeySignIn;
    }

    /**
     * @return array{source: string, extra_local_accounts: bool, require_second_factor: bool, min_password_length: int, passkey_sign_in: bool}
     */
    public function toArray(): array
    {
        return [
            'source' => $this->source->value,
            'extra_local_accounts' => $this->extraLocalAccounts,
            'require_second_factor' => $this->requireSecondFactor,
            'min_password_length' => $this->minPasswordLength,
            'passkey_sign_in' => $this->passkeySignIn,
        ];
    }
}
