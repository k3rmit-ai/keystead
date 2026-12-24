<?php

declare(strict_types=1);

namespace Keystead\Backup\Http;

use Keystead\Backup\BackupStatus;
use Keystead\Tenancy\Domain\TenantId;
use Twig\Extension\AbstractExtension;
use Twig\TwigFunction;

/**
 * tenant_backup_status(id): the newest backup outcome of a tenant
 * (BackupStatus), for the platform's tenant page and the tenant
 * administration's overview.
 */
final class BackupStatusExtension extends AbstractExtension
{
    public function __construct(private readonly BackupStatus $status)
    {
    }

    public function getFunctions(): array
    {
        return [new TwigFunction('tenant_backup_status', fn (string $tenantId): ?array => $this->status->latest(TenantId::fromString($tenantId)))];
    }
}
