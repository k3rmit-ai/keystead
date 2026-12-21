<?php

declare(strict_types=1);

namespace Keystead\Identity\Directory;

use Doctrine\DBAL\Connection;
use Doctrine\DBAL\Types\Types;
use Keystead\Audit\Actor;
use Keystead\Audit\AuditTrail;
use Keystead\Identity\Account\TenantUser;
use Psr\Clock\ClockInterface;

/**
 * Running sessions of directory accounts follow the directory (ADR 0024):
 * every CHECK_SECONDS the directory is asked whether the person still
 * exists under that name and may sign in. When the directory says no, the
 * session ends. When it cannot be asked, the session continues for at
 * most GRACE_SECONDS after the last confirmation, so an outage does not
 * throw everybody out, but a leaver does not keep a session for long.
 */
final readonly class DirectorySessionCheck
{
    public const int CHECK_SECONDS = 300;
    public const int GRACE_SECONDS = 3600;

    public function __construct(
        private DirectoryAuthenticator $directory,
        private Connection $connection,
        private AuditTrail $trail,
        private ClockInterface $clock,
    ) {
    }

    /**
     * Whether the session of this directory account may continue. Runs in
     * the account's tenant.
     */
    public function allows(TenantUser $user): bool
    {
        $externalId = $user->externalId();
        if ($user->isLocal() || null === $externalId) {
            return true;
        }
        $now = $this->clock->now();
        $checked = $user->directoryCheckedAt();
        if (null !== $checked && $now->getTimestamp() - $checked->getTimestamp() < self::CHECK_SECONDS) {
            return true;
        }

        $valid = $this->directory->isStillValid($externalId, $user->username());
        if (true === $valid) {
            // Directly, without the entity manager: nothing else of this request is written.
            $this->connection->update('users', ['directory_checked_at' => $now], ['id' => $user->id(), 'tenant_id' => $user->tenantId()->value], ['directory_checked_at' => Types::DATETIME_IMMUTABLE]);
            $user->markDirectoryChecked($now);

            return true;
        }
        if (null === $valid) {
            return null !== $checked && $now->getTimestamp() - $checked->getTimestamp() < self::GRACE_SECONDS;
        }
        $this->trail->recordTenantEvent('session.ended_by_directory', Actor::system('directory'), ['username' => $user->username()], 'user', $user->id());

        return false;
    }
}
