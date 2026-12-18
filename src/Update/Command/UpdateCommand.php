<?php

declare(strict_types=1);

namespace Keystead\Update\Command;

use Keystead\Update\AutoUpdatePolicy;
use Keystead\Update\Source\UpdateChannel;
use Keystead\Update\UpdateFailed;
use Keystead\Update\UpdaterFactory;
use Keystead\Update\Verification\VerificationFailed;
use Psr\Log\LoggerInterface;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Logger\ConsoleLogger;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Style\SymfonyStyle;

#[AsCommand(name: 'keystead:update', description: 'Check for, verify and install Keystead updates')]
final class UpdateCommand extends Command
{
    public function __construct(
        private readonly UpdaterFactory $factory,
        private readonly LoggerInterface $logger,
        private readonly string $channel,
        private readonly string $mode,
        private readonly string $window,
        private readonly string $deployment,
    ) {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this
            ->addOption('check', null, InputOption::VALUE_NONE, 'Only show whether an update is available')
            ->addOption('channel', null, InputOption::VALUE_REQUIRED, 'Release channel: stable, beta or alpha')
            ->addOption('from-dir', null, InputOption::VALUE_REQUIRED, 'Install from a directory with a downloaded release (offline)')
            ->addOption('auto', null, InputOption::VALUE_NONE, 'Scheduled run: follow KEYSTEAD_UPDATE_MODE and KEYSTEAD_UPDATE_WINDOW')
            ->addOption('yes', 'y', InputOption::VALUE_NONE, 'Install without asking for confirmation')
            ->setHelp(<<<'HELP'
                Run this command as the deploy user, never as the web server user.

                  <info>bin/console keystead:update --check</info>           show available update
                  <info>bin/console keystead:update</info>                   install after confirmation
                  <info>bin/console keystead:update --from-dir=/tmp/rel</info>  offline install
                  <info>bin/console keystead:update --auto</info>            used by the systemd timer
                HELP);
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $io = new SymfonyStyle($input, $output);

        if ('docker' === $this->deployment) {
            return $this->dockerInstructions($io, true === $input->getOption('check'));
        }

        $layout = $this->factory->layout();
        if (null === $layout) {
            $io->error('Keystead is not running from an installation layout (<base>/releases/<version>). Set KEYSTEAD_BASE_DIR or install with the release package.');

            return Command::FAILURE;
        }

        $channelOption = $input->getOption('channel');
        $channel = UpdateChannel::tryFrom(\is_string($channelOption) ? $channelOption : $this->channel);
        if (null === $channel) {
            $io->error('Unknown channel; use stable, beta or alpha.');

            return Command::FAILURE;
        }

        $runner = $this->factory->runner($layout, new ConsoleLogger($output));

        try {
            if ($runner->recover()) {
                $io->warning('An interrupted update was found and rolled back.');
            }

            $installed = $layout->currentVersion();
            if (null === $installed) {
                $io->error('No active release found.');

                return Command::FAILURE;
            }

            $fromDir = $input->getOption('from-dir');
            if (\is_string($fromDir) && '' !== $fromDir) {
                if (true !== $input->getOption('yes') && !$io->confirm(\sprintf('Install the release from %s?', $fromDir), false)) {
                    return Command::SUCCESS;
                }
                $result = $runner->installFromDirectory($fromDir);
                $io->success(\sprintf('Keystead updated from %s to %s.', $result->from->toString(), $result->to->toString()));

                return Command::SUCCESS;
            }

            $source = $this->factory->source($layout);
            $available = $source->latest($channel);
            if (null === $available || !$available->version->isNewerThan($installed)) {
                $io->success(\sprintf('Keystead %s is up to date (channel: %s).', $installed->toString(), $channel->value));

                return Command::SUCCESS;
            }

            $io->section(\sprintf('Update available: %s → %s', $installed->toString(), $available->version->toString()));
            if (null !== $available->publishedAt) {
                $io->text('Published: '.$available->publishedAt->format('Y-m-d H:i').' UTC');
            }
            $notes = trim($available->notes);
            if ('' !== $notes) {
                $io->text(\array_slice(explode("\n", $notes), 0, 40));
            }

            if (true === $input->getOption('check')) {
                return Command::SUCCESS;
            }

            if (true === $input->getOption('auto')) {
                $policy = new AutoUpdatePolicy($this->mode, $this->window);
                if (!$policy->shouldInstall($installed, $available->version, new \DateTimeImmutable())) {
                    $io->note(\sprintf('Not installing automatically (mode: %s). Run keystead:update to install.', $policy->mode()));
                    $this->logger->notice('Keystead update {version} is available.', ['version' => $available->version->toString()]);

                    return Command::SUCCESS;
                }
            } elseif (true !== $input->getOption('yes') && !$io->confirm('Install this update now?', false)) {
                return Command::SUCCESS;
            }

            $result = $runner->installFromSource($source, $available);
            $this->logger->notice('Keystead updated from {from} to {to}.', ['from' => $result->from->toString(), 'to' => $result->to->toString()]);
            $io->success(\sprintf('Keystead updated from %s to %s.', $result->from->toString(), $result->to->toString()));

            return Command::SUCCESS;
        } catch (UpdateFailed|VerificationFailed $e) {
            $this->logger->error('Keystead update failed: {message}', ['message' => $e->getMessage()]);
            $io->error($e->getMessage());

            return Command::FAILURE;
        }
    }

    private function dockerInstructions(SymfonyStyle $io, bool $checkOnly): int
    {
        $io->note([
            'This installation runs in Docker; the container never patches itself.',
            'To update: set the new image tag in compose.yaml, then run',
            '  docker compose pull && docker compose up -d',
            'Migrations run automatically before the application starts. See docs/ops/docker.md.',
        ]);

        return $checkOnly ? Command::SUCCESS : Command::FAILURE;
    }
}
