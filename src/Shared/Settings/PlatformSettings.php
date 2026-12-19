<?php

declare(strict_types=1);

namespace Keystead\Shared\Settings;

use Doctrine\DBAL\Connection;
use Psr\Clock\ClockInterface;

/**
 * Installation-wide settings (table platform_settings), changed on the
 * command line only.
 */
final readonly class PlatformSettings
{
    /** allow|deny: whether new tenants let their admins read all secrets (ADR 0009). */
    public const string ADMIN_VISIBILITY_DEFAULT = 'admin_visibility_default';

    /** Set by keystead:setup when the installation was set up. */
    public const string SETUP_COMPLETED_AT = 'setup_completed_at';

    public function __construct(
        private Connection $connection,
        private ClockInterface $clock,
    ) {
    }

    public function get(string $key): ?string
    {
        $value = $this->connection->fetchOne('SELECT value FROM platform_settings WHERE name = ?', [$key]);

        return \is_string($value) ? $value : null;
    }

    public function set(string $key, string $value): void
    {
        $this->connection->transactional(function () use ($key, $value): void {
            $now = $this->clock->now()->setTimezone(new \DateTimeZone('UTC'))->format('Y-m-d H:i:s');
            if (0 === (int) $this->connection->update('platform_settings', ['value' => $value, 'updated_at' => $now], ['name' => $key])) {
                $this->connection->insert('platform_settings', ['name' => $key, 'value' => $value, 'updated_at' => $now]);
            }
        });
    }
}
