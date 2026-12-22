<?php

declare(strict_types=1);

namespace Keystead\Update\Maintenance;

/**
 * Maintenance mode is a flag file in the shared directory, so it applies to
 * every release and survives the symlink switch.
 *
 * Enabling it creates a random bypass token. A request for the health
 * endpoint carrying that token in the X-Keystead-Maintenance-Bypass header
 * is served normally, which lets the updater health-check the new release
 * before reopening; every other request gets the maintenance page.
 */
final readonly class MaintenanceMode
{
    public const string BYPASS_HEADER = 'X-Keystead-Maintenance-Bypass';

    public function __construct(private string $flagFile)
    {
    }

    /**
     * @return string the bypass token
     */
    public function enable(string $reason): string
    {
        $directory = \dirname($this->flagFile);
        if (!is_dir($directory) && !mkdir($directory, 0o755, true) && !is_dir($directory)) {
            throw new \RuntimeException('Cannot create the maintenance flag directory.');
        }
        $token = bin2hex(random_bytes(32));
        $payload = json_encode(['since' => gmdate('Y-m-d\TH:i:s\Z'), 'reason' => $reason, 'bypass' => $token], \JSON_THROW_ON_ERROR);
        // Written beside the flag and renamed over it: the directory is
        // shared with the web server user, and rename() replaces a link
        // planted there instead of writing through it.
        $temporary = tempnam($directory, '.maintenance-');
        if (false === $temporary || \dirname($temporary) !== $directory) {
            throw new \RuntimeException('Cannot write the maintenance flag.');
        }
        if (false === file_put_contents($temporary, $payload) || !chmod($temporary, 0o640) || !rename($temporary, $this->flagFile)) {
            @unlink($temporary);
            throw new \RuntimeException('Cannot write the maintenance flag.');
        }

        return $token;
    }

    public function disable(): void
    {
        if (is_file($this->flagFile)) {
            unlink($this->flagFile);
        }
    }

    public function isEnabled(): bool
    {
        return is_file($this->flagFile);
    }

    public function allowsBypass(?string $token): bool
    {
        if (null === $token || 64 !== \strlen($token)) {
            return false;
        }
        $raw = is_file($this->flagFile) ? file_get_contents($this->flagFile) : false;
        $data = false === $raw ? null : json_decode($raw, true);
        $expected = \is_array($data) ? ($data['bypass'] ?? null) : null;

        return \is_string($expected) && hash_equals($expected, $token);
    }
}
