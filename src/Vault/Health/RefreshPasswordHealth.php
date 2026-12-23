<?php

declare(strict_types=1);

namespace Keystead\Vault\Health;

/**
 * Analyse the changed passwords of one tenant (ADR 0040); dispatched with
 * a TenantStamp after secrets are saved and hourly for every tenant.
 */
final readonly class RefreshPasswordHealth
{
}
