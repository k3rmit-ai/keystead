<?php

declare(strict_types=1);

namespace Keystead\Identity\Directory;

use Keystead\Tenancy\Domain\AuthSource;

/**
 * Checks sign-in names and passwords against the current tenant's
 * directory. Implemented by the Directory module (ADR 0024); Identity only
 * knows this port.
 */
interface DirectoryAuthenticator
{
    /**
     * The directory type configured for the current tenant, or null.
     */
    public function configuredSource(): ?AuthSource;

    /**
     * @return ?DirectoryIdentity the person, or null for an unknown name, a
     *                            wrong or empty password, or an account the
     *                            directory has disabled, locked or expired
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
