<?php

declare(strict_types=1);

namespace Keystead\Identity\Group;

final class GroupExists extends \RuntimeException
{
    public function __construct(?\Throwable $previous = null)
    {
        parent::__construct('A group with this name already exists.', 0, $previous);
    }
}
