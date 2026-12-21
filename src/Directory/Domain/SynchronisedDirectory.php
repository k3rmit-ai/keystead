<?php

declare(strict_types=1);

namespace Keystead\Directory\Domain;

use Keystead\Tenancy\Domain\TenantId;

/**
 * A tenant's directory connection that the synchronisation runs against
 * (LDAP/AD or Entra ID).
 */
interface SynchronisedDirectory
{
    public function id(): string;

    public function tenantId(): TenantId;

    /** How many directory accounts may lose access in one synchronisation. */
    public function maxDepartures(int $directoryAccounts): int;

    /**
     * @param array<string, int|string> $summary
     */
    public function recordSync(string $status, array $summary, \DateTimeImmutable $now): void;

    public function lastSyncAt(): ?\DateTimeImmutable;

    public function lastSyncStatus(): ?string;
}
