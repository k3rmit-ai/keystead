<?php

declare(strict_types=1);

namespace Keystead\Backup\Command;

use Keystead\Backup\BackupVerifier;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;

#[AsCommand(name: 'keystead:tenant:backup-verify', description: 'Check a tenant backup without restoring it')]
final class TenantBackupVerifyCommand extends Command
{
    public function __construct(private readonly BackupVerifier $verifier)
    {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this->addArgument('file', InputArgument::REQUIRED, 'The .ksbackup file');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $file = $input->getArgument('file');
        $report = $this->verifier->verify(\is_string($file) ? $file : '');
        if (null !== $report->header) {
            $output->writeln(\sprintf('Tenant %s (%s), backed up %s with Keystead %s, schema %s.', $report->prefix, $report->header->tenantId, $report->header->createdAt, $report->header->keysteadVersion, $report->header->schemaVersion));
        }
        foreach ($report->counts as $table => $count) {
            $output->writeln(\sprintf('  %-28s %d', $table, $count), OutputInterface::VERBOSITY_VERBOSE);
        }
        if (!$report->intact()) {
            foreach ($report->problems as $problem) {
                $output->writeln('<error>'.$problem.'</error>');
            }

            return Command::FAILURE;
        }
        $output->writeln(\sprintf('Intact: %d rows, %d audit events.', array_sum($report->counts), $report->auditEvents));
        foreach ($report->notes as $note) {
            $output->writeln('<comment>Not restorable here: '.$note.'</comment>');
        }

        return Command::SUCCESS;
    }
}
