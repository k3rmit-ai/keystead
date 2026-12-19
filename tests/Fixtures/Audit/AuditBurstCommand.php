<?php

declare(strict_types=1);

namespace Keystead\Tests\Fixtures\Audit;

use Keystead\Audit\Actor;
use Keystead\Audit\AuditTrail;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\TenantId;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * Test only: appends events as fast as possible, so several processes can
 * race on the same chains.
 */
#[AsCommand(name: 'keystead:test:audit-burst')]
final class AuditBurstCommand extends Command
{
    public function __construct(
        private readonly AuditTrail $trail,
        private readonly TenantContext $context,
    ) {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this->addArgument('tenant', InputArgument::REQUIRED)->addArgument('count', InputArgument::REQUIRED);
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $tenantArgument = $input->getArgument('tenant');
        $countArgument = $input->getArgument('count');
        $tenant = TenantId::fromString(\is_string($tenantArgument) ? $tenantArgument : '');
        $count = is_numeric($countArgument) ? (int) $countArgument : 0;
        $actor = Actor::system('burst-'.getmypid());
        for ($i = 0; $i < $count; ++$i) {
            $this->trail->recordPlatformEvent('test.burst', $actor, ['n' => $i]);
            $this->context->runAs($tenant, fn () => $this->trail->recordTenantEvent('test.burst', $actor, ['n' => $i]));
        }

        return Command::SUCCESS;
    }
}
