<?php

declare(strict_types=1);

namespace Keystead\Identity\Directory;

use Symfony\Component\HttpFoundation\Request;

/**
 * Sign-in at an external identity provider (Microsoft Entra ID, ADR 0026):
 * completes the provider's redirect back to Keystead. Implemented by the
 * Directory module.
 */
interface ExternalSignIn
{
    /**
     * Whether the request is the provider's redirect back to Keystead.
     */
    public function isCallback(Request $request): bool;

    /**
     * Validates the redirect (state, code, ID token) and returns the
     * tenant and the person.
     *
     * @throws ExternalSignInFailed
     */
    public function finish(Request $request): ExternalIdentity;
}
