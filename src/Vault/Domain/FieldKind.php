<?php

declare(strict_types=1);

namespace Keystead\Vault\Domain;

/**
 * How a template field is entered and shown. Every field is encrypted
 * whatever its kind (ADR 0031); the kind only affects the form and the
 * revealed view.
 */
enum FieldKind: string
{
    /** One line, shown unmasked once revealed (card holder, IBAN, host). */
    case Text = 'text';

    /** One line, masked until shown (password, PIN). */
    case Secret = 'secret';

    /** Several lines, shown unmasked once revealed (notes, public key). */
    case Multiline = 'multiline';

    /** Several lines, masked until shown (private key, licence key). */
    case SecretMultiline = 'secret_multiline';

    /** A TOTP secret or otpauth URI: the current code is shown. */
    case Totp = 'totp';

    public function multiline(): bool
    {
        return self::Multiline === $this || self::SecretMultiline === $this;
    }

    public function masked(): bool
    {
        return self::Secret === $this || self::SecretMultiline === $this || self::Totp === $this;
    }
}
