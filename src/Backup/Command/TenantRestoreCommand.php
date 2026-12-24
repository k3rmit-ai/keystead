<?php

declare(strict_types=1);

namespace Keystead\Backup\Command;

use Keystead\Audit\Actor;
use Keystead\Backup\BackupVerifier;
use Keystead\Backup\RestoreRefused;
use Keystead\Backup\TenantRestore;
use Psr\Log\LoggerInterface;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

#[AsCommand(name: 'keystead:tenant:restore', description: 'Replace a tenant with one of its backups')]
final class TenantRestoreCommand extends Command
{
    public function __construct(
        private readonly BackupVerifier $verifier,
        private readonly TenantRestore $restore,
        private readonly LoggerInterface $logger,
    ) {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this
            ->addArgument('file', InputArgument::REQUIRED, 'The .ksbackup file')
            ->addOption('confirm', null, InputOption::VALUE_REQUIRED, 'Repeat the tenant prefix to confirm')
            ->setHelp(<<<'HELP'
                Replaces all data of the tenant with the backup: changes since the
                backup are lost. The backup is checked completely first; only a backup
                taken with the same database and schema version is restored (restore it
                with that Keystead version, then update). Everyone of the tenant signs in
                again afterwards.

                  <info>keystead:tenant:restore /path/keystead-tenant-….ksbackup --confirm=ACME</info>
                HELP);
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $file = $input->getArgument('file');
        $file = \is_string($file) ? $file : '';
        $report = $this->verifier->verify($file);
        if (!$report->intact() || null === $report->header) {
            foreach ($report->problems as $problem) {
                $output->writeln('<error>'.$problem.'</error>');
            }

            return Command::FAILURE;
        }
        $confirm = $input->getOption('confirm');
        if (!\is_string($confirm) || strtoupper($confirm) !== $report->prefix) {
            $output->writeln(\sprintf('<error>This replaces tenant %s with its backup of %s. Repeat the prefix to confirm: --confirm=%s</error>', $report->prefix, $report->header->createdAt, $report->prefix));

            return Command::INVALID;
        }
        try {
            $this->restore->restore($file, Actor::cli());
        } catch (RestoreRefused $e) {
            $output->writeln('<error>'.$e->getMessage().'</error>');

            return Command::FAILURE;
        }
        $this->logger->warning('Tenant restored from a backup', ['tenant' => $report->header->tenantId, 'backup_created_at' => $report->header->createdAt]);
        $output->writeln(\sprintf('Restored tenant %s to its state of %s (%d rows).', $report->prefix, $report->header->createdAt, array_sum($report->counts)));

        return Command::SUCCESS;
    }
}
