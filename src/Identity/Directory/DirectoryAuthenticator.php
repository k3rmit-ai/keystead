<?php

declare(strict_types=1);

namespace Keystead\Identity\Directory;

use Keystead\Tenancy\Domain\AuthSource;

/**
 * Checks sign-in names and passwords against the current tenant's
 * directory, and whether people may keep their sessions. Implemented by
 * the Directory module (ADR 0024, 0026); Identity only knows this port.
 */
interface DirectoryAuthenticator
{
    /**
     * Whether the current tenant has a directory of this type configured.
     */
    public function isConfigured(AuthSource $source): bool;

    /**
     * @return ?DirectoryIdentity the person, or null for an unknown name, a
     *                            wrong or empty password, an account the
     *                            directory has disabled, locked or expired,
     *                            or a directory without password sign-in
     *                            (Entra ID)
     *
     * @throws DirectoryUnavailable
     */
    public function authenticate(string $username, #[\SensitiveParameter] string $password): ?DirectoryIdentity;

    /**
     * Whether the directory still has this person under this name and lets
     * them sign in (for running sessions; no password involved).
     *
     * @return ?bool null when the directory cannot be asked right now
     */
    public function isStillValid(string $externalId, string $username): ?bool;
}
