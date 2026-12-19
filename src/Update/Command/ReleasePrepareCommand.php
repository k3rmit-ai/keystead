<?php

declare(strict_types=1);

namespace Keystead\Update\Command;

use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\ArrayInput;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * Called by the updater on the *new* release after extraction, before the
 * switch, and by the Docker `migrate` service before the app starts.
 * Warms the cache (skipped in Docker, where the image ships a warm,
 * read-only cache); database migrations are added in Phase 1.
 */
#[AsCommand(name: 'keystead:release:prepare', description: 'Prepare this release after installation (cache warm-up, migrations)')]
final class ReleasePrepareCommand extends Command
{
    protected function configure(): void
    {
        $this->addOption('no-warmup', null, InputOption::VALUE_NONE, 'Skip the cache warm-up (the cache is already warm and read-only)');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        if (true === $input->getOption('no-warmup')) {
            $output->writeln('Cache warm-up skipped.');

            return Command::SUCCESS;
        }

        $application = $this->getApplication();
        if (null === $application) {
            return Command::FAILURE;
        }

        $warmup = new ArrayInput(['command' => 'cache:warmup']);
        $warmup->setInteractive(false);

        return $application->find('cache:warmup')->run($warmup, $output);
    }
}
