<?php

declare(strict_types=1);

namespace Keystead\Metrics;

use Psr\Log\LoggerInterface;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\HttpFoundation\IpUtils;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Contracts\Cache\CacheInterface;
use Symfony\Contracts\Cache\ItemInterface;

/**
 * Prometheus metrics (ADR 0043). Off unless KEYSTEAD_METRICS_TOKEN is set
 * (at least 32 characters); then only requests with that bearer token, and
 * from KEYSTEAD_METRICS_ALLOW (addresses or networks) when that is set, get
 * the metrics. The result is cached for 15 seconds, so frequent scrapes
 * cost the database little. Outside every firewall: no session.
 */
final readonly class MetricsController
{
    private const int CACHE_SECONDS = 15;
    private const int MIN_TOKEN_LENGTH = 32;

    public function __construct(
        private MetricsCollector $collector,
        private CacheInterface $cache,
        private LoggerInterface $keysteadSecurityLogger,
        #[Autowire('%env(KEYSTEAD_METRICS_TOKEN)%')]
        #[\SensitiveParameter]
        private string $token,
        #[Autowire('%env(KEYSTEAD_METRICS_ALLOW)%')]
        private string $allow,
    ) {
    }

    #[Route('/metrics', name: 'metrics', methods: ['GET'])]
    public function __invoke(Request $request): Response
    {
        $token = trim($this->token);
        if (\strlen($token) < self::MIN_TOKEN_LENGTH) {
            return self::plain('Not Found', Response::HTTP_NOT_FOUND);
        }
        $allowed = array_values(array_filter(array_map(trim(...), explode(',', $this->allow)), static fn (string $v): bool => '' !== $v));
        if ([] !== $allowed && !IpUtils::checkIp((string) $request->getClientIp(), $allowed)) {
            $this->refused($request, 'address');

            return self::plain('Forbidden', Response::HTTP_FORBIDDEN);
        }
        $header = $request->headers->get('Authorization', '');
        $given = str_starts_with($header, 'Bearer ') ? substr($header, 7) : '';
        if (!hash_equals(hash('sha256', $token), hash('sha256', $given))) {
            $this->refused($request, 'token');
            $response = self::plain('Unauthorized', Response::HTTP_UNAUTHORIZED);
            $response->headers->set('WWW-Authenticate', 'Bearer realm="keystead-metrics"');

            return $response;
        }

        $text = $this->cache->get('keystead_metrics', function (ItemInterface $item): string {
            $item->expiresAfter(self::CACHE_SECONDS);

            return PrometheusText::render($this->collector->collect());
        });
        $response = new Response($text, Response::HTTP_OK, ['Content-Type' => PrometheusText::CONTENT_TYPE]);
        $response->headers->set('Cache-Control', 'no-store');

        return $response;
    }

    private function refused(Request $request, string $reason): void
    {
        $this->keysteadSecurityLogger->warning('Metrics request refused', ['event' => 'metrics.refused', 'reason' => $reason, 'client_ip' => $request->getClientIp()]);
    }

    private static function plain(string $text, int $status): Response
    {
        return new Response($text."\n", $status, ['Content-Type' => 'text/plain; charset=utf-8', 'Cache-Control' => 'no-store']);
    }
}
