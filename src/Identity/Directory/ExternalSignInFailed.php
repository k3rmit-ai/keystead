<?php

declare(strict_types=1);

namespace Keystead\Identity\Directory;

/**
 * The external sign-in did not succeed. The reason is a stable key for the
 * audit log; people see the same message for every reason.
 */
final class ExternalSignInFailed extends \RuntimeException
{
    public function __construct(public readonly string $reason, ?\Throwable $previous = null)
    {
        parent::__construct('External sign-in failed: '.$reason, 0, $previous);
    }
}
