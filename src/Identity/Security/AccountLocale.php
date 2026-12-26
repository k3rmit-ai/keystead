<?php

declare(strict_types=1);

namespace Keystead\Identity\Security;

use Symfony\Component\EventDispatcher\Attribute\AsEventListener;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\KernelEvents;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;
use Symfony\Component\Translation\LocaleSwitcher;

/**
 * Shows the pages of a signed-in account in its chosen display language.
 * Runs right after the firewall (priority 8), which has refreshed the
 * account from the database; without a choice, the language of the
 * browser applies (framework.set_locale_from_accept_language).
 */
#[AsEventListener(event: KernelEvents::REQUEST, priority: 7)]
final readonly class AccountLocale
{
    public function __construct(
        private TokenStorageInterface $tokens,
        private LocaleSwitcher $switcher,
    ) {
    }

    public function __invoke(RequestEvent $event): void
    {
        $user = $this->tokens->getToken()?->getUser();
        $locale = $user instanceof AuthenticatedAccount ? $user->locale : null;
        if (null === $locale) {
            return;
        }
        $event->getRequest()->setLocale($locale);
        $this->switcher->setLocale($locale);
    }
}
