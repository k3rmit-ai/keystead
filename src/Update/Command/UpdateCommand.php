<?php

declare(strict_types=1);

namespace Keystead\Update\Command;

use Keystead\Audit\Actor;
use Keystead\Audit\AuditTrail;
use Keystead\Shared\Settings\PlatformSettings;
use Keystead\Update\AutoUpdatePolicy;
use Keystead\Update\Install\InstallLayout;
use Keystead\Update\Request\RequestProgressLogger;
use Keystead\Update\Request\UpdateRequest;
use Keystead\Update\Request\UpdateRequests;
use Keystead\Update\Request\UpdateRequestStatus;
use Keystead\Update\Source\UpdateChannel;
use Keystead\Update\UpdateFailed;
use Keystead\Update\UpdateResult;
use Keystead\Update\UpdaterFactory;
use Keystead\Update\UpdateRunner;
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
    /** Platform setting: when the request timer last ran (UTC), see UpdatesController. */
    public const string HEARTBEAT = 'update_requests_heartbeat';

    public function __construct(
        private readonly UpdaterFactory $factory,
        private readonly LoggerInterface $logger,
        private readonly string $channel,
        private readonly string $mode,
        private readonly string $window,
        private readonly string $deployment,
        private readonly ?UpdateRequests $requests = null,
        private readonly ?AuditTrail $trail = null,
        private readonly ?PlatformSettings $settings = null,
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
            ->addOption('requested', null, InputOption::VALUE_NONE, 'Carry out a due update requested in the platform administration (timer keystead-update-requests)')
            ->setHelp(<<<'HELP'
                Run this command as the deploy user, never as the web server user.

                  <info>bin/console keystead:update --check</info>           show available update
                  <info>bin/console keystead:update</info>                   install after confirmation
                  <info>bin/console keystead:update --from-dir=/tmp/rel</info>  offline install
                  <info>bin/console keystead:update --auto</info>            used by the systemd timer
                  <info>bin/console keystead:update --requested</info>       carry out an update requested in the browser
                HELP);
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $io = new SymfonyStyle($input, $output);

        if ('docker' === $this->deployment) {
            // Docker never takes requests: the page shows the commands instead.
            return true === $input->getOption('requested') ? Command::SUCCESS : $this->dockerInstructions($io, true === $input->getOption('check'));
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

        if (true === $input->getOption('requested')) {
            return $this->runRequested($io, $output, $layout);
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

    /**
     * Carries out a due request from the platform administration (ADR
     * 0029). The request only names a version: it must still be the newest
     * release of its channel and newer than the installed one; the release
     * is verified and installed exactly like an interactive update.
     */
    private function runRequested(SymfonyStyle $io, OutputInterface $output, InstallLayout $layout): int
    {
        if (null === $this->requests || null === $this->trail) {
            $io->error('Update requests are not available.');

            return Command::FAILURE;
        }
        // A heartbeat for the platform page: requests are only offered while this timer runs.
        $this->settings?->set(self::HEARTBEAT, gmdate('Y-m-d H:i:s'));

        // systemd starts one run at a time: a request still running now belongs to a run that died.
        $interrupted = $this->requests->failInterrupted();
        $runner = $this->factory->runner($layout, new ConsoleLogger($output));
        try {
            if ($runner->recover()) {
                $io->warning('An interrupted update was found and rolled back.');
            }
        } catch (UpdateFailed $e) {
            if ('lock' === $e->step) {
                // Another update (the hourly timer, the command line) is running: try again next minute.
                return Command::SUCCESS;
            }
            throw $e;
        }
        if ($interrupted > 0) {
            $this->trail->recordPlatformEvent('update.interrupted', Actor::cli(), ['requests' => $interrupted]);
        }
        $request = $this->requests->claimDue();
        if (null === $request) {
            return Command::SUCCESS;
        }
        $context = ['request' => $request->id, 'version' => $request->version, 'requested_by' => $request->requestedByLabel];
        $this->trail->recordPlatformEvent('update.started', Actor::cli(), $context, 'update_request', $request->id);
        $runner = $this->factory->runner($layout, new RequestProgressLogger(new ConsoleLogger($output), $this->requests, $request->id));

        try {
            $result = $this->installRequested($layout, $request, $runner);
        } catch (UpdateFailed $e) {
            if ('lock' === $e->step) {
                // Someone started another update meanwhile: keep the request for the next minute.
                $this->requests->requeue($request->id);

                return Command::SUCCESS;
            }
            $this->requests->finish($request->id, UpdateRequestStatus::Failed, $e->getMessage());
            $this->trail->recordPlatformEvent('update.failed', Actor::cli(), $context, 'update_request', $request->id);
            $this->logger->error('Requested Keystead update failed: {message}', ['message' => $e->getMessage()]);
            $io->error($e->getMessage());

            return Command::FAILURE;
        } catch (VerificationFailed $e) {
            $this->requests->finish($request->id, UpdateRequestStatus::Failed, $e->getMessage());
            $this->trail->recordPlatformEvent('update.failed', Actor::cli(), $context, 'update_request', $request->id);
            $this->logger->error('Requested Keystead update failed: {message}', ['message' => $e->getMessage()]);
            $io->error($e->getMessage());

            return Command::FAILURE;
        } catch (\Throwable $e) {
            $this->requests->finish($request->id, UpdateRequestStatus::Failed, 'The update failed unexpectedly; see the server log.');
            $this->trail->recordPlatformEvent('update.failed', Actor::cli(), $context, 'update_request', $request->id);

            throw $e;
        }
        if (\is_string($result)) {
            $this->requests->finish($request->id, UpdateRequestStatus::Failed, $result);
            $this->trail->recordPlatformEvent('update.failed', Actor::cli(), $context, 'update_request', $request->id);
            $io->error($result);

            return Command::FAILURE;
        }
        $this->requests->finish($request->id, UpdateRequestStatus::Succeeded, \sprintf('Updated from %s to %s.', $result->from->toString(), $result->to->toString()));
        $this->trail->recordPlatformEvent('update.succeeded', Actor::cli(), [...$context, 'from' => $result->from->toString()], 'update_request', $request->id);
        $this->logger->notice('Keystead updated from {from} to {to} on request.', ['from' => $result->from->toString(), 'to' => $result->to->toString()]);
        $io->success(\sprintf('Keystead updated from %s to %s.', $result->from->toString(), $result->to->toString()));

        return Command::SUCCESS;
    }

    /**
     * @return UpdateResult|string the result, or why the request no longer applies
     */
    private function installRequested(InstallLayout $layout, UpdateRequest $request, UpdateRunner $runner): UpdateResult|string
    {
        $installed = $layout->currentVersion() ?? throw UpdateFailed::at('preflight', 'No active release found.');
        // The channel is the server's configuration, never the request's.
        $channel = UpdateChannel::tryFrom($this->channel) ?? throw UpdateFailed::at('preflight', 'KEYSTEAD_UPDATE_CHANNEL is not a known channel.');
        if ($request->channel !== $channel->value) {
            return \sprintf('The request was made for channel %s, but this server follows %s; request the update again.', $request->channel, $channel->value);
        }
        $source = $this->factory->source($layout);
        $available = $source->latest($channel);
        if (null === $available || $available->version->toString() !== $request->version) {
            return \sprintf('Release %s is no longer the newest of channel %s; request the update again.', $request->version, $channel->value);
        }
        if (!$available->version->isNewerThan($installed)) {
            return \sprintf('Keystead %s is already installed.', $installed->toString());
        }

        return $runner->installFromSource($source, $available);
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
