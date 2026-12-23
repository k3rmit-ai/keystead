<?php

declare(strict_types=1);

namespace Keystead\Shared\Http;

use Symfony\Component\EventDispatcher\Attribute\AsEventListener;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\KernelEvents;

/**
 * Gives every web request an id for correlating log lines, error pages and
 * the reverse proxy's log (ASVS V16.2.1).
 *
 * An X-Request-Id header is taken over only from a trusted proxy
 * (TRUSTED_PROXIES) and only in a safe form; otherwise a new random id is
 * made. The id is returned in the X-Request-Id response header.
 */
final readonly class RequestId
{
    public const string ATTRIBUTE = '_keystead_request_id';
    public const string HEADER = 'X-Request-Id';

    public function __construct(private RequestStack $requests)
    {
    }

    /**
     * The id of the current main request, null outside web requests.
     */
    public function current(): ?string
    {
        $id = $this->requests->getMainRequest()?->attributes->get(self::ATTRIBUTE);

        return \is_string($id) ? $id : null;
    }

    #[AsEventListener(event: KernelEvents::REQUEST, priority: 4096)]
    public function onRequest(RequestEvent $event): void
    {
        if (!$event->isMainRequest()) {
            return;
        }
        $request = $event->getRequest();
        $request->attributes->set(self::ATTRIBUTE, self::fromProxy($request) ?? bin2hex(random_bytes(16)));
    }

    #[AsEventListener(event: KernelEvents::RESPONSE, priority: -4096)]
    public function onResponse(ResponseEvent $event): void
    {
        if (!$event->isMainRequest()) {
            return;
        }
        $id = $event->getRequest()->attributes->get(self::ATTRIBUTE);
        if (\is_string($id)) {
            $event->getResponse()->headers->set(self::HEADER, $id);
        }
    }

    private static function fromProxy(Request $request): ?string
    {
        if (!$request->isFromTrustedProxy()) {
            return null;
        }
        $id = $request->headers->get(self::HEADER);

        return \is_string($id) && 1 === preg_match('/^[A-Za-z0-9._:-]{8,128}$/D', $id) ? $id : null;
    }
}
