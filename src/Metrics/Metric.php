<?php

declare(strict_types=1);

namespace Keystead\Metrics;

/**
 * One Prometheus gauge with its samples.
 */
final readonly class Metric
{
    /**
     * @param list<array{array<string, string>, int|float}> $samples labels and value
     */
    public function __construct(
        public string $name,
        public string $help,
        public array $samples,
    ) {
        if (1 !== preg_match('/^keystead_[a-z0-9_]+$/D', $name)) {
            throw new \InvalidArgumentException('Invalid metric name.');
        }
    }

    public static function single(string $name, string $help, int|float $value): self
    {
        return new self($name, $help, [[[], $value]]);
    }
}
