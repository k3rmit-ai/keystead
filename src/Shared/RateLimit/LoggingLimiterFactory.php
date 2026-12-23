<?php

declare(strict_types=1);

namespace Keystead\Shared\RateLimit;

use Psr\Log\LoggerInterface;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\RateLimiter\LimiterInterface;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;

/**
 * Decorates every Keystead rate limiter (LoggingLimiterPass) so that each
 * refused attempt leaves a line in the security log (ASVS V16.3.2). The
 * limiter key is not logged: it may hold a sign-in name.
 */
final readonly class LoggingLimiterFactory implements RateLimiterFactoryInterface
{
    public function __construct(
        private RateLimiterFactoryInterface $inner,
        private string $name,
        private LoggerInterface $logger,
        private RequestStack $requests,
    ) {
    }

    public function create(?string $key = null): LimiterInterface
    {
        return new LoggingLimiter($this->inner->create($key), $this->name, $this->logger, $this->requests);
    }
}
