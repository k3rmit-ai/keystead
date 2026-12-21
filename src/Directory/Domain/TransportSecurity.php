<?php

declare(strict_types=1);

namespace Keystead\Directory\Domain;

/**
 * How the connection to the directory is encrypted. There is no plain-text
 * option: the certificate is always verified.
 */
enum TransportSecurity: string
{
    /** TLS from the first byte (ldaps://, port 636). */
    case Ldaps = 'ldaps';
    /** StartTLS on a plain connection (ldap://, port 389) before anything else. */
    case StartTls = 'starttls';

    public function defaultPort(): int
    {
        return self::Ldaps === $this ? 636 : 389;
    }
}
