<?php

declare(strict_types=1);

namespace Keystead\Identity\Security;

use Symfony\Component\Security\Core\Exception\AuthenticationException;

/**
 * The password was right; the second factor is still missing. Not an
 * error shown to the user: the authenticator redirects to the code form.
 */
final class SecondFactorRequired extends AuthenticationException
{
    public function getMessageKey(): string
    {
        return 'login.second_factor_required';
    }
}
