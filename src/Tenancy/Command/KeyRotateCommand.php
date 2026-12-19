<?php

declare(strict_types=1);

namespace Keystead\Tenancy\Command;

use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tenancy\Key\TenantKeyRotation;
use Keystead\Tenancy\TenantRepository;
use Psr\Log\LoggerInterface;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

#[AsCommand(name: 'keystead:key:rotate', description: 'Replace a tenant\'s key and re-encrypt its data')]
final class KeyRotateCommand extends Command
{
    public function __construct(
        private readonly TenantRepository $tenants,
        private readonly TenantKeyRotation $rotation,
        private readonly LoggerInterface $logger,
    ) {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this
            ->addArgument('prefix', InputArgument::OPTIONAL, 'Login prefix of the tenant')
            ->addOption('all', null, InputOption::VALUE_NONE, 'Rotate the keys of all tenants')
            ->addOption('no-wait', null, InputOption::VALUE_NONE, 'Do not wait for the grace period; run the command again later to delete the old key')
            ->setHelp(<<<'HELP'
                The old key is deleted after a grace period (default 5 minutes), because a
                request or job may still be writing with it. The command waits for it unless
                --no-wait is given. An interrupted rotation is finished by running the
                command again.
                HELP);
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        if (true === $input->getOption('all')) {
            $tenants = $this->tenants->all();
        } elseif (null !== $input->getArgument('prefix')) {
            $tenant = TenantCommandSupport::tenantFromArgument($input, $output, $this->tenants);
            if (null === $tenant) {
                return Command::FAILURE;
            }
            $tenants = [$tenant];
        } else {
            $output->writeln('<error>Name a tenant prefix or use --all.</error>');

            return Command::INVALID;
        }

        $ids = array_map(static fn (Tenant $tenant): array => [$tenant->id(), $tenant->prefix()->value], $tenants);
        $pending = [];
        foreach ($ids as [$id, $prefix]) {
            $result = $this->rotation->rotate($id);
            if (!$result->finished()) {
                $pending[] = [$id, $prefix];
            }
            $this->logger->notice('Tenant key rotated', ['tenant' => $id->value, 'active_version' => $result->activeVersion, 'deleted_versions' => $result->deletedVersions]);
            $output->writeln(\sprintf(
                '%s: %s key version %d, re-encrypted %d value(s), deleted version(s) %s.',
                $prefix,
                $result->resumed ? 'finished interrupted rotation; active' : 'active',
                $result->activeVersion,
                $result->reencrypted,
                [] === $result->deletedVersions ? '-' : implode(', ', $result->deletedVersions),
            ));
        }

        if ([] !== $pending && true !== $input->getOption('no-wait')) {
            $output->writeln(\sprintf('Waiting %d seconds before deleting the old key version(s)...', $result->graceSeconds));
            sleep($result->graceSeconds + 1);
            foreach ($pending as [$id, $prefix]) {
                $result = $this->rotation->rotate($id);
                $output->writeln(\sprintf('%s: deleted version(s) %s.', $prefix, [] === $result->deletedVersions ? '-' : implode(', ', $result->deletedVersions)));
            }
        } elseif ([] !== $pending) {
            $output->writeln('Old key versions are kept for the grace period; run the command again afterwards to delete them.');
        }

        return Command::SUCCESS;
    }
}
