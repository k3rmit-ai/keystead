<?php

declare(strict_types=1);

namespace Keystead\Shared\RateLimit;

use Psr\Log\LoggerInterface;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\RateLimiter\LimiterInterface;
use Symfony\Component\RateLimiter\RateLimit;
use Symfony\Component\RateLimiter\Reservation;

/**
 * A limiter that logs refused consumption (LoggingLimiterFactory).
 */
final readonly class LoggingLimiter implements LimiterInterface
{
    public function __construct(
        private LimiterInterface $inner,
        private string $name,
        private LoggerInterface $logger,
        private RequestStack $requests,
    ) {
    }

    public function reserve(int $tokens = 1, ?float $maxTime = null): Reservation
    {
        return $this->inner->reserve($tokens, $maxTime);
    }

    public function consume(int $tokens = 1): RateLimit
    {
        $limit = $this->inner->consume($tokens);
        if (!$limit->isAccepted()) {
            $request = $this->requests->getMainRequest();
            $this->logger->warning('Rate limit reached', [
                'event' => 'rate_limit.reached',
                'limiter' => $this->name,
                'route' => $request?->attributes->get('_route'),
                'client_ip' => $request?->getClientIp(),
                'retry_after' => $limit->getRetryAfter()->getTimestamp(),
            ]);
        }

        return $limit;
    }

    public function reset(): void
    {
        $this->inner->reset();
    }
}
