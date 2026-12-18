<?php

declare(strict_types=1);

namespace Keystead\Update\Archive;

final class UnsafeArchive extends \RuntimeException
{
    public static function because(string $reason): self
    {
        return new self('Unsafe or invalid release archive: '.$reason.'.');
    }
}
