<?php

declare(strict_types=1);

namespace Keystead\Update\Command;

use Doctrine\DBAL\Connection;
use Keystead\Update\Database\MigrationStatus;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\DependencyInjection\Attribute\Autowire;

/**
 * Called by the updater on the *new* release before the switch. Reaching
 * this point means the kernel and container boot; the checks below cover
 * runtime requirements. var/share must exist: in an installation it is the
 * link to <base>/shared/var/share created by the updater. The database must
 * be reachable and fully migrated.
 */
#[AsCommand(name: 'keystead:release:health', description: 'Check that this release can run')]
final class ReleaseHealthCommand extends Command
{
    public function __construct(
        private readonly Connection $connection,
        private readonly MigrationStatus $migrations,
        #[Autowire('%kernel.project_dir%/var/share')]
        private readonly string $shareDir,
    ) {
        parent::__construct();
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $problems = [];
        foreach (['sodium', 'intl'] as $extension) {
            if (!\extension_loaded($extension)) {
                $problems[] = \sprintf('PHP extension "%s" is not loaded.', $extension);
            }
        }
        if (!is_dir($this->shareDir)) {
            $problems[] = 'Share directory is missing: '.$this->shareDir;
        }

        try {
            $this->connection->executeQuery('SELECT 1');
            $pending = $this->migrations->pending();
            if ($pending > 0) {
                $problems[] = \sprintf('%d database migration(s) have not run.', $pending);
            }
        } catch (\Throwable $e) {
            $problems[] = 'Database is not reachable: '.$e->getMessage();
        }

        foreach ($problems as $problem) {
            $output->writeln('<error>'.$problem.'</error>');
        }
        if ([] !== $problems) {
            return Command::FAILURE;
        }

        $output->writeln('ok');

        return Command::SUCCESS;
    }
}
