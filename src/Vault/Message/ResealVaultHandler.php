<?php

declare(strict_types=1);

namespace Keystead\Vault\Message;

use Keystead\Identity\Group\AdministratorGroup;
use Keystead\Vault\Vault;
use Psr\Log\LoggerInterface;
use Symfony\Component\Messenger\Attribute\AsMessageHandler;

/**
 * Runs in the tenant context the TenantMiddleware sets from the stamp.
 */
#[AsMessageHandler]
final readonly class ResealVaultHandler
{
    public function __construct(
        private AdministratorGroup $administrators,
        private Vault $vault,
        private LoggerInterface $logger,
    ) {
    }

    public function __invoke(ResealVault $message): void
    {
        $this->administrators->synchronise();
        $result = $this->vault->resealAll();
        $this->logger->info('Vault key shares renewed.', ['reason' => $message->reason, 'items_changed' => $result['changed']]);
        if ([] !== $result['refused']) {
            // Left unchanged rather than sealed to nobody; needs an operator.
            $this->logger->error('Some vault items have no principal left who could decrypt them.', ['items' => $result['refused']]);
        }
    }
}
