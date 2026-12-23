<?php

declare(strict_types=1);

namespace Keystead\Send;

/**
 * A send that cannot be created; the reason is a translation key suffix.
 */
final class SendRefused extends \RuntimeException
{
    public const string DISABLED = 'disabled';
    public const string INVALID = 'invalid';
    public const string EXPIRY = 'expiry';
    public const string TOO_MANY = 'too_many';

    public function __construct(public readonly string $reason)
    {
        parent::__construct('Secure Send refused: '.$reason);
    }
}
