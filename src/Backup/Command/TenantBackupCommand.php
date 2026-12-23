<?php

declare(strict_types=1);

namespace Keystead\Backup\Command;

use Keystead\Audit\Actor;
use Keystead\Backup\TenantBackups;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tenancy\Domain\TenantPrefix;
use Keystead\Tenancy\TenantRepository;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

#[AsCommand(name: 'keystead:tenant:backup', description: 'Back up tenants and check each backup')]
final class TenantBackupCommand extends Command
{
    public function __construct(
        private readonly TenantRepository $tenants,
        private readonly TenantBackups $backups,
    ) {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this
            ->addArgument('prefix', InputArgument::OPTIONAL | InputArgument::IS_ARRAY, 'Login prefixes of the tenants')
            ->addOption('all', null, InputOption::VALUE_NONE, 'Back up every tenant')
            ->addOption('dir', null, InputOption::VALUE_REQUIRED, 'Directory (default KEYSTEAD_BACKUP_DIR)')
            ->setHelp(<<<'HELP'
                Writes an encrypted backup of each tenant (ADR 0042) and then checks it
                completely without writing to the database: decryption, row counts,
                tenant keys and the audit chain. The newest KEYSTEAD_BACKUP_KEEP backups
                of each tenant are kept.

                  <info>keystead:tenant:backup ACME</info>
                  <info>keystead:tenant:backup --all</info>

                Restore with <info>keystead:tenant:restore</info>; the root key file is needed.
                HELP);
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        /** @var list<string> $prefixes */
        $prefixes = $input->getArgument('prefix');
        $all = true === $input->getOption('all');
        if ($all === ([] !== $prefixes)) {
            $output->writeln('<error>Name tenants or use --all.</error>');

            return Command::INVALID;
        }
        $tenants = [];
        if ($all) {
            $tenants = $this->tenants->all();
        } else {
            foreach ($prefixes as $prefix) {
                $tenant = $this->tenants->findByPrefix(TenantPrefix::fromString($prefix));
                if (!$tenant instanceof Tenant) {
                    $output->writeln(\sprintf('<error>No tenant with prefix %s.</error>', strtoupper($prefix)));

                    return Command::FAILURE;
                }
                $tenants[] = $tenant;
            }
        }
        $directory = $input->getOption('dir');
        $status = Command::SUCCESS;
        foreach ($tenants as $tenant) {
            try {
                [$result, $report] = $this->backups->backUp($tenant->id(), Actor::cli(), \is_string($directory) ? $directory : null);
            } catch (\Throwable $e) {
                $output->writeln(\sprintf('<error>%s: backup failed: %s</error>', $tenant->prefix(), $e->getMessage()));
                $status = Command::FAILURE;
                continue;
            }
            if (!$report->intact()) {
                $output->writeln(\sprintf('<error>%s: %s failed its check: %s</error>', $tenant->prefix(), $result->path, implode(' ', $report->problems)));
                $status = Command::FAILURE;
                continue;
            }
            $output->writeln(\sprintf('%s: %s (%d rows, %s bytes), checked: %d audit events intact.', $tenant->prefix(), $result->path, array_sum($result->counts), number_format($result->bytes, 0, '.', ' '), $report->auditEvents));
        }

        return $status;
    }
}
