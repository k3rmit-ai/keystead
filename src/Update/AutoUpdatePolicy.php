<?php

declare(strict_types=1);

namespace Keystead\Update;

/**
 * Decides whether the scheduled run may install an update on its own.
 *
 * Mode "notify" never installs. Mode "patch" installs stable patch releases
 * (same major and minor version) inside the optional maintenance window
 * "HH:MM-HH:MM" (end exclusive, may cross midnight; empty = any time).
 */
final readonly class AutoUpdatePolicy
{
    private ?int $windowStart;
    private ?int $windowEnd;

    public function __construct(private string $mode, string $window)
    {
        if (!\in_array($mode, ['notify', 'patch'], true)) {
            throw new \InvalidArgumentException('Update mode must be "notify" or "patch".');
        }

        if ('' === trim($window)) {
            $this->windowStart = null;
            $this->windowEnd = null;

            return;
        }
        if (1 !== preg_match('/^([01]\d|2[0-3]):([0-5]\d)-([01]\d|2[0-3]):([0-5]\d)$/D', trim($window), $m)) {
            throw new \InvalidArgumentException('Maintenance window must look like "02:00-04:00".');
        }
        $this->windowStart = (int) $m[1] * 60 + (int) $m[2];
        $this->windowEnd = (int) $m[3] * 60 + (int) $m[4];
    }

    public function mode(): string
    {
        return $this->mode;
    }

    public function shouldInstall(Version $installed, Version $available, \DateTimeImmutable $now): bool
    {
        if ('patch' !== $this->mode || !$available->isNewerThan($installed) || $available->isPrerelease()) {
            return false;
        }
        if ($available->major !== $installed->major || $available->minor !== $installed->minor) {
            return false;
        }

        return $this->insideWindow($now);
    }

    private function insideWindow(\DateTimeImmutable $now): bool
    {
        if (null === $this->windowStart || null === $this->windowEnd) {
            return true;
        }
        $minute = (int) $now->format('G') * 60 + (int) $now->format('i');

        return $this->windowStart <= $this->windowEnd
            ? $minute >= $this->windowStart && $minute < $this->windowEnd
            : $minute >= $this->windowStart || $minute < $this->windowEnd;
    }
}
