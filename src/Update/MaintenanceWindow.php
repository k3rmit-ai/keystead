<?php

declare(strict_types=1);

namespace Keystead\Update;

/**
 * The maintenance window KEYSTEAD_UPDATE_WINDOW ("HH:MM-HH:MM", server time
 * zone, end exclusive, may cross midnight; empty = none).
 */
final readonly class MaintenanceWindow
{
    private function __construct(
        private int $start,
        private int $end,
    ) {
    }

    /**
     * @throws \InvalidArgumentException for a malformed window
     */
    public static function parse(string $window): ?self
    {
        $window = trim($window);
        if ('' === $window) {
            return null;
        }
        if (1 !== preg_match('/^([01]\d|2[0-3]):([0-5]\d)-([01]\d|2[0-3]):([0-5]\d)$/D', $window, $m)) {
            throw new \InvalidArgumentException('Maintenance window must look like "02:00-04:00".');
        }

        return new self((int) $m[1] * 60 + (int) $m[2], (int) $m[3] * 60 + (int) $m[4]);
    }

    public function contains(\DateTimeImmutable $time): bool
    {
        $minute = (int) $time->format('G') * 60 + (int) $time->format('i');

        return $this->start <= $this->end
            ? $minute >= $this->start && $minute < $this->end
            : $minute >= $this->start || $minute < $this->end;
    }

    /**
     * $now if it lies inside the window, otherwise the next start.
     */
    public function nextStart(\DateTimeImmutable $now): \DateTimeImmutable
    {
        if ($this->contains($now)) {
            return $now;
        }
        $start = $now->setTime(intdiv($this->start, 60), $this->start % 60);

        return $start > $now ? $start : $start->modify('+1 day');
    }

    /**
     * The end of the window that contains $start.
     */
    public function endAfter(\DateTimeImmutable $start): \DateTimeImmutable
    {
        $end = $start->setTime(intdiv($this->end, 60), $this->end % 60);

        return $end > $start ? $end : $end->modify('+1 day');
    }

    public function describe(): string
    {
        return \sprintf('%02d:%02d–%02d:%02d', intdiv($this->start, 60), $this->start % 60, intdiv($this->end, 60), $this->end % 60);
    }
}
