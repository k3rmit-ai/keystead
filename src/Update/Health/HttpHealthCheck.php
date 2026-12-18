<?php

declare(strict_types=1);

namespace Keystead\Update\Health;

use Keystead\Update\Maintenance\MaintenanceMode;
use Keystead\Update\UpdateFailed;
use Symfony\Contracts\HttpClient\Exception\ExceptionInterface;
use Symfony\Contracts\HttpClient\HttpClientInterface;

/**
 * Calls the public /health endpoint after the switch. Maintenance mode is
 * still on at that point, so the request carries the bypass token.
 */
final readonly class HttpHealthCheck implements PostSwitchHealthCheck
{
    public function __construct(
        private HttpClientInterface $client,
        private string $url,
        private int $attempts = 5,
        private int $delayMicroseconds = 2_000_000,
    ) {
    }

    public function check(#[\SensitiveParameter] string $maintenanceBypassToken): void
    {
        $last = 'no response';
        for ($i = 0; $i < $this->attempts; ++$i) {
            try {
                $response = $this->client->request('GET', $this->url, [
                    'timeout' => 10,
                    'max_redirects' => 0,
                    'headers' => [MaintenanceMode::BYPASS_HEADER => $maintenanceBypassToken],
                ]);
                if (200 === $response->getStatusCode() && '{"status":"ok"}' === $response->getContent(false)) {
                    return;
                }
                $last = 'HTTP '.$response->getStatusCode();
            } catch (ExceptionInterface $e) {
                $last = $e->getMessage();
            }
            if ($i + 1 < $this->attempts) {
                usleep($this->delayMicroseconds);
            }
        }

        throw UpdateFailed::at('health', 'HTTP health check failed: '.$last);
    }
}
