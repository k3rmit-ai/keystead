<?php

declare(strict_types=1);

namespace Keystead\Shared\Http;

use Symfony\Bundle\SecurityBundle\Security;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;
use Symfony\Component\HttpKernel\Event\ControllerEvent;
use Symfony\Component\HttpKernel\Exception\TooManyRequestsHttpException;
use Symfony\Component\HttpKernel\KernelEvents;
use Symfony\Component\RateLimiter\RateLimiterFactoryInterface;

/**
 * Anti-automation for changes in the vault and Secure Send (ASVS V2.4.1):
 * every signed-in person may send a generous number of changing requests
 * (create, edit, delete, share, upload) in a window; a script that floods
 * them gets 429. Routes with their own limit (revealing, the public send
 * page, the import waiting page) are not counted here.
 */
final readonly class WriteThrottle
{
    private const array PREFIXES = ['vault_', 'send_'];
    private const array EXEMPT = ['vault_item_reveal', 'vault_attachment_download', 'vault_import_ready', 'send_public_open'];

    public function __construct(
        private Security $security,
        #[Autowire(service: 'limiter.keystead_vault_write')]
        private RateLimiterFactoryInterface $limiter,
    ) {
    }

    #[AsEventListener(event: KernelEvents::CONTROLLER, priority: -16)]
    public function onController(ControllerEvent $event): void
    {
        $request = $event->getRequest();
        if (!$event->isMainRequest() || !$request->isMethod('POST')) {
            return;
        }
        $route = $request->attributes->get('_route');
        if (!\is_string($route)) {
            return;
        }
        if (\in_array($route, self::EXEMPT, true) || [] === array_filter(self::PREFIXES, static fn (string $prefix): bool => str_starts_with($route, $prefix))) {
            return;
        }
        $user = $this->security->getUser();
        if (null === $user) {
            return;
        }
        $limit = $this->limiter->create(hash('sha256', $user->getUserIdentifier()))->consume();
        if (!$limit->isAccepted()) {
            throw new TooManyRequestsHttpException($limit->getRetryAfter()->getTimestamp() - time());
        }
    }
}
