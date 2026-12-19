<?php

declare(strict_types=1);

namespace Keystead\Identity\Account;

final class AccountExists extends \RuntimeException
{
    public function __construct(?\Throwable $previous = null)
    {
        parent::__construct('The account already exists.', 0, $previous);
    }
}
