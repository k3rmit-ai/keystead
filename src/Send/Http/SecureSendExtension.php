<?php

declare(strict_types=1);

namespace Keystead\Send\Http;

use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\TenantRepository;
use Twig\Extension\AbstractExtension;
use Twig\TwigFunction;

/**
 * secure_send_enabled(): whether the current tenant allows Secure Send,
 * for the navigation and the "Send securely" button.
 */
final class SecureSendExtension extends AbstractExtension
{
    public function __construct(
        private readonly TenantContext $context,
        private readonly TenantRepository $tenants,
    ) {
    }

    public function getFunctions(): array
    {
        return [new TwigFunction('secure_send_enabled', $this->enabled(...))];
    }

    public function enabled(): bool
    {
        $tenant = $this->context->currentOrNull();

        return null !== $tenant && true === $this->tenants->find($tenant)?->secureSendEnabled();
    }
}
