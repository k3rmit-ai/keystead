<?php

declare(strict_types=1);

namespace Keystead\Update\Verification;

/**
 * Raised whenever a release, signature or manifest fails verification.
 * Callers must abort the update without changing anything.
 */
final class VerificationFailed extends \RuntimeException
{
    public function __construct(public readonly VerificationError $error, string $message)
    {
        parent::__construct($message);
    }

    public static function because(VerificationError $error, string $message): self
    {
        return new self($error, $message);
    }
}
