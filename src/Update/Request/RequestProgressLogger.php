<?php

declare(strict_types=1);

namespace Keystead\Update\Request;

use Psr\Log\AbstractLogger;
use Psr\Log\LoggerInterface;

/**
 * Passes the updater's log on and records each informational message as
 * the current step of the request, so the platform page can show progress.
 * The updater logs no secrets (release names, steps, paths).
 */
final class RequestProgressLogger extends AbstractLogger
{
    public function __construct(
        private readonly LoggerInterface $inner,
        private readonly UpdateRequests $requests,
        private readonly string $requestId,
    ) {
    }

    /**
     * @param array<array-key, mixed> $context
     */
    public function log($level, string|\Stringable $message, array $context = []): void
    {
        $this->inner->log($level, $message, $context);
        if (\in_array($level, ['info', 'notice', 'warning'], true)) {
            try {
                $this->requests->progress($this->requestId, self::interpolate((string) $message, $context));
            } catch (\Throwable) {
                // Progress is informational: it must never fail (and roll back) an update.
            }
        }
    }

    /**
     * @param array<array-key, mixed> $context
     */
    private static function interpolate(string $message, array $context): string
    {
        $replace = [];
        foreach ($context as $key => $value) {
            if (\is_scalar($value) || $value instanceof \Stringable) {
                $replace['{'.$key.'}'] = (string) $value;
            }
        }

        return strtr($message, $replace);
    }
}
