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
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

#[AsCommand(name: 'keystead:tenant:delete', description: 'Delete a disabled tenant')]
final class TenantDeleteCommand extends Command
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
        $this
            ->addArgument('prefix', InputArgument::REQUIRED, 'Login prefix of the tenant')
            ->addOption('confirm', null, InputOption::VALUE_REQUIRED, 'Repeat the prefix to confirm')
            ->setHelp(<<<'HELP'
                Deletes a tenant permanently. Rows of the tenant in other tables are
                removed by their foreign keys (ON DELETE CASCADE). The tenant must be disabled first
                (<info>keystead:tenant:disable</info>), and the prefix must be repeated:

                  <info>keystead:tenant:delete ACME --confirm=ACME</info>
                HELP);
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $tenant = TenantCommandSupport::tenantFromArgument($input, $output, $this->tenants);
        if (null === $tenant) {
            return Command::FAILURE;
        }
        $confirm = $input->getOption('confirm');
        if (!\is_string($confirm) || strtoupper($confirm) !== $tenant->prefix()->value) {
            $output->writeln(\sprintf('<error>Repeat the prefix to confirm: --confirm=%s</error>', $tenant->prefix()));

            return Command::INVALID;
        }
        if ($tenant->isActive()) {
            $output->writeln(\sprintf('<error>Tenant %s is active. Disable it first with keystead:tenant:disable.</error>', $tenant->prefix()));

            return Command::FAILURE;
        }

        $id = $tenant->id();
        $prefix = $tenant->prefix();
        $this->lifecycle->delete($tenant);

        $this->logger->warning('Tenant deleted', ['tenant' => $id->value, 'prefix' => $prefix->value]);
        $output->writeln(\sprintf('Deleted tenant %s (id %s).', $prefix, $id));

        return Command::SUCCESS;
    }
}
