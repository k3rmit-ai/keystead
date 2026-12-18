<?php

declare(strict_types=1);

namespace Keystead\Update;

/**
 * An update step failed. `step` names the step for logs, audit and tests.
 */
final class UpdateFailed extends \RuntimeException
{
    public function __construct(public readonly string $step, string $message, ?\Throwable $previous = null)
    {
        parent::__construct($message, 0, $previous);
    }

    public static function at(string $step, string $message, ?\Throwable $previous = null): self
    {
        return new self($step, $message, $previous);
    }
}
