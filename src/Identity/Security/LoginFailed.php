<?php

declare(strict_types=1);

namespace Keystead\Identity\Security;

use Symfony\Component\Security\Core\Exception\AuthenticationException;

/**
 * A failed sign-in step. The message key is the only thing the user sees;
 * it never tells whether tenant, user name, password or code was wrong.
 */
final class LoginFailed extends AuthenticationException
{
    public function __construct(private readonly string $key = 'login.error.invalid')
    {
        parent::__construct($key);
    }

    public function getMessageKey(): string
    {
        return $this->key;
    }
}
