<?php

declare(strict_types=1);

namespace Keystead\Tenancy\Command;

use Keystead\Tenancy\TenantLifecycle;
use Keystead\Tenancy\TenantRepository;
use Psr\Log\LoggerInterface;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;

#[AsCommand(name: 'keystead:tenant:enable', description: 'Enable a disabled tenant again')]
final class TenantEnableCommand extends Command
{
    public function __construct(
        private readonly TenantRepository $tenants,
        private readonly TenantLifecycle $lifecycle,
        private readonly LoggerInterface $logger,
    ) {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this->addArgument('prefix', InputArgument::REQUIRED, 'Login prefix of the tenant');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $tenant = TenantCommandSupport::tenantFromArgument($input, $output, $this->tenants);
        if (null === $tenant) {
            return Command::FAILURE;
        }
        if (!$this->lifecycle->enable($tenant)) {
            $output->writeln(\sprintf('Tenant %s is already active.', $tenant->prefix()));

            return Command::SUCCESS;
        }

        $this->logger->notice('Tenant enabled', ['tenant' => $tenant->id()->value, 'prefix' => $tenant->prefix()->value]);
        $output->writeln(\sprintf('Enabled tenant %s.', $tenant->prefix()));

        return Command::SUCCESS;
    }
}
