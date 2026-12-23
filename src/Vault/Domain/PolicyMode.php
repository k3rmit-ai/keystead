<?php

declare(strict_types=1);

namespace Keystead\Vault\Domain;

/**
 * What a password that breaks the policy does (ADR 0039).
 */
enum PolicyMode: string
{
    /** Saved after the user confirms. */
    case Warn = 'warn';
    /** Not saved. */
    case Block = 'block';
}
