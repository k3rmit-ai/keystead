<?php

declare(strict_types=1);

namespace Keystead\Update\Maintenance;

use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\KernelEvents;

/**
 * Answers every request with 503 while an update is running. Deliberately
 * minimal: no version or reason is disclosed, nothing is cached.
 */
final readonly class MaintenanceSubscriber implements EventSubscriberInterface
{
    private const string PAGE = <<<'HTML'
        <!DOCTYPE html>
        <html lang="en"><head><meta charset="UTF-8"><title>Keystead</title></head>
        <body><main>
        <h1>Maintenance</h1>
        <p>Keystead is being updated and will be back in a few minutes.</p>
        <p lang="de">Keystead wird aktualisiert und ist in wenigen Minuten wieder erreichbar.</p>
        </main></body></html>
        HTML;

    public function __construct(private MaintenanceMode $mode)
    {
    }

    public static function getSubscribedEvents(): array
    {
        return [KernelEvents::REQUEST => ['onKernelRequest', 4096]];
    }

    public function onKernelRequest(RequestEvent $event): void
    {
        if (!$event->isMainRequest() || !$this->mode->isEnabled()) {
            return;
        }
        $request = $event->getRequest();
        // The bypass opens the health check only, never the application.
        if ('/health' === $request->getPathInfo() && $request->isMethodSafe()
            && $this->mode->allowsBypass($request->headers->get(MaintenanceMode::BYPASS_HEADER))) {
            return;
        }

        $response = new Response(self::PAGE, Response::HTTP_SERVICE_UNAVAILABLE, [
            'Retry-After' => '120',
            'Cache-Control' => 'no-store',
            'Content-Type' => 'text/html; charset=UTF-8',
        ]);
        $event->setResponse($response);
    }
}
