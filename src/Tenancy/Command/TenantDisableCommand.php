<?php

declare(strict_types=1);

namespace Keystead\Tenancy\Command;

use Keystead\Tenancy\TenantRepository;
use Psr\Clock\ClockInterface;
use Psr\Log\LoggerInterface;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;

#[AsCommand(name: 'keystead:tenant:disable', description: 'Disable a tenant: nobody can sign in, its jobs are rejected, data is kept')]
final class TenantDisableCommand extends Command
{
    public function __construct(
        private readonly TenantRepository $tenants,
        private readonly ClockInterface $clock,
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
        if (!$tenant->isActive()) {
            $output->writeln(\sprintf('Tenant %s is already disabled.', $tenant->prefix()));

            return Command::SUCCESS;
        }

        $tenant->disable($this->clock->now());
        $this->tenants->save();

        $this->logger->notice('Tenant disabled', ['tenant' => $tenant->id()->value, 'prefix' => $tenant->prefix()->value]);
        $output->writeln(\sprintf('Disabled tenant %s.', $tenant->prefix()));

        return Command::SUCCESS;
    }
}
