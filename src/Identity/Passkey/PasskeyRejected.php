<?php

declare(strict_types=1);

namespace Keystead\Identity\Passkey;

/**
 * A passkey registration or sign-in that did not verify, or a limit.
 */
final class PasskeyRejected extends \RuntimeException
{
    public const string INVALID = 'invalid';
    public const string TOO_MANY = 'too_many';
    public const string EXISTS = 'exists';

    public function __construct(public readonly string $reason, ?\Throwable $previous = null)
    {
        parent::__construct('Passkey rejected: '.$reason, 0, $previous);
    }
}
