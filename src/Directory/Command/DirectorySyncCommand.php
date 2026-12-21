<?php

declare(strict_types=1);

namespace Keystead\Directory\Command;

use Keystead\Audit\Actor;
use Keystead\Directory\Sync\DirectorySync;
use Keystead\Directory\Sync\SyncReport;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\TenantRepository;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Formatter\OutputFormatter;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

#[AsCommand(name: 'keystead:directory:sync', description: 'Synchronise a tenant\'s directory accounts now (or preview the changes)')]
final class DirectorySyncCommand extends Command
{
    use EntersTenant;

    public function __construct(
        private readonly TenantRepository $tenants,
        private readonly TenantContext $context,
        private readonly DirectorySync $sync,
    ) {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this
            ->addArgument('prefix', InputArgument::REQUIRED, 'Login prefix of the tenant')
            ->addOption('dry-run', null, InputOption::VALUE_NONE, 'Show what would change; change nothing')
            ->addOption('allow-mass-change', null, InputOption::VALUE_NONE, 'Apply even when more accounts lose access, a role or a group than the departure limit allows, or the directory reports no users')
            ->setHelp('The worker runs this every 15 minutes for every directory tenant.');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        if (null === $this->enterTenant($input, $output, $this->tenants, $this->context)) {
            return Command::FAILURE;
        }
        $report = $this->sync->run(Actor::cli(), true === $input->getOption('dry-run'), true === $input->getOption('allow-mass-change'));

        $output->writeln(\sprintf('Status:        %s%s%s', $report->status, '' === $report->reason ? '' : ' ('.OutputFormatter::escape($report->reason).')', $report->dryRun ? ', dry run' : ''));
        if (SyncReport::SKIPPED === $report->status || SyncReport::FAILED === $report->status) {
            return Command::FAILURE;
        }
        $output->writeln(\sprintf('Directory:     %d users', $report->directoryUsers));
        $output->writeln(\sprintf('Accounts:      %d active directory accounts', $report->accounts));
        $output->writeln(\sprintf('Departures:    %d (limit %d)%s', \count($report->departed), $report->allowedDepartures, [] === $report->departed ? '' : ': '.OutputFormatter::escape(implode(', ', $report->departed))));
        $output->writeln(\sprintf('Returns:       %d%s', \count($report->returned), [] === $report->returned ? '' : ': '.OutputFormatter::escape(implode(', ', $report->returned))));
        $output->writeln(\sprintf('Profiles:      %d updated', $report->profileUpdates));
        $output->writeln(\sprintf('Role/groups:   %d accounts changed', $report->assignmentChanges));
        if ([] !== $report->missingGroups) {
            $output->writeln(\sprintf('<comment>Mapped groups missing or empty in the directory: %s. Roles and groups were left unchanged; fix or remove the mappings.</comment>', OutputFormatter::escape(implode(', ', $report->missingGroups))));
        }
        if (SyncReport::HALTED === $report->status) {
            $output->writeln('<error>Nothing changed: too many accounts would lose access, a role or a group, or the directory reported no users. Check the directory, then run again with --allow-mass-change if this is intended.</error>');

            return Command::FAILURE;
        }

        return Command::SUCCESS;
    }
}
