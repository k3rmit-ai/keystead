<?php

declare(strict_types=1);

namespace Keystead\Shared\Http;

use Doctrine\DBAL\Connection;
use Psr\Log\LoggerInterface;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;

/**
 * Health probe for load balancers, container orchestration and the
 * updater's post-switch check. Reports 503 when the database is not
 * reachable.
 *
 * Deliberately discloses nothing about versions, the environment or the
 * cause of a failure; the cause is logged.
 */
final readonly class HealthController
{
    public function __construct(
        private Connection $connection,
        private LoggerInterface $logger,
    ) {
    }

    #[Route('/health', name: 'health', methods: ['GET'])]
    public function __invoke(): JsonResponse
    {
        try {
            $this->connection->executeQuery('SELECT 1');
            $response = new JsonResponse(['status' => 'ok']);
        } catch (\Throwable $e) {
            $this->logger->error('Health check: database not reachable: {message}', ['message' => $e->getMessage()]);
            $response = new JsonResponse(['status' => 'unavailable'], Response::HTTP_SERVICE_UNAVAILABLE);
        }
        $response->headers->set('Cache-Control', 'no-store');

        return $response;
    }
}
