<?php

declare(strict_types=1);

namespace Keystead\Directory\Domain;

/**
 * How Keystead proves to Entra ID that it is the registered app.
 */
enum EntraCredential: string
{
    /** A certificate whose private key signs a client assertion (preferred). */
    case Certificate = 'certificate';
    /** A client secret. */
    case Secret = 'secret';
}
