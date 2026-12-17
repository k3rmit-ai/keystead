<?php

declare(strict_types=1);

namespace Keystead\Shared\Http;

use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\KernelEvents;

/**
 * Adds security headers to every main response, including error pages.
 */
final readonly class SecurityHeadersSubscriber implements EventSubscriberInterface
{
    private const string HSTS = 'max-age=63072000; includeSubDomains';

    private const string PERMISSIONS_POLICY = 'accelerometer=(), camera=(), geolocation=(), gyroscope=(), '
        .'magnetometer=(), microphone=(), payment=(), usb=(), interest-cohort=()';

    public function __construct(private CspNonce $nonce)
    {
    }

    public static function getSubscribedEvents(): array
    {
        // Low priority: run after controllers and the error handler set their headers.
        return [KernelEvents::RESPONSE => ['onKernelResponse', -256]];
    }

    public function onKernelResponse(ResponseEvent $event): void
    {
        if (!$event->isMainRequest()) {
            return;
        }

        $headers = $event->getResponse()->headers;
        $headers->set('Content-Security-Policy', $this->contentSecurityPolicy());
        $headers->set('X-Content-Type-Options', 'nosniff');
        $headers->set('X-Frame-Options', 'DENY');
        $headers->set('Referrer-Policy', 'no-referrer');
        $headers->set('Cross-Origin-Opener-Policy', 'same-origin');
        $headers->set('Cross-Origin-Resource-Policy', 'same-origin');
        $headers->set('Permissions-Policy', self::PERMISSIONS_POLICY);

        if ($event->getRequest()->isSecure()) {
            $headers->set('Strict-Transport-Security', self::HSTS);
        }
    }

    private function contentSecurityPolicy(): string
    {
        $nonce = "'nonce-".$this->nonce->get()."'";

        return implode('; ', [
            "default-src 'self'",
            "script-src 'self' ".$nonce,
            "style-src 'self' ".$nonce,
            "img-src 'self' data:",
            "font-src 'self'",
            "connect-src 'self'",
            "object-src 'none'",
            "base-uri 'none'",
            "form-action 'self'",
            "frame-ancestors 'none'",
        ]);
    }
}
