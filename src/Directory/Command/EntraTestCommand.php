<?php

declare(strict_types=1);

namespace Keystead\Directory\Command;

use Keystead\Directory\Entra\EntraConnections;
use Keystead\Directory\Entra\EntraDirectory;
use Keystead\Identity\Directory\DirectoryUnavailable;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\TenantRepository;
use Psr\Clock\ClockInterface;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Formatter\OutputFormatter;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;

#[AsCommand(name: 'keystead:entra:test', description: 'Show a tenant\'s Entra ID connection and test the credential and Graph permissions')]
final class EntraTestCommand extends Command
{
    use EntersTenant;

    public function __construct(
        private readonly TenantRepository $tenants,
        private readonly TenantContext $context,
        private readonly EntraConnections $connections,
        private readonly EntraDirectory $directory,
        private readonly ClockInterface $clock,
    ) {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this->addArgument('prefix', InputArgument::REQUIRED, 'Login prefix of the tenant');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        if (null === ($tenant = $this->enterTenant($input, $output, $this->tenants, $this->context))) {
            return Command::FAILURE;
        }
        $connection = $this->connections->current();
        if (null === $connection) {
            $output->writeln('<error>The tenant has no Entra ID connection (keystead:entra:configure).</error>');

            return Command::FAILURE;
        }
        $output->writeln(\sprintf('Entra tenant: %s (%s cloud)', $connection->entraTenantId(), $connection->cloud()->value));
        $output->writeln(\sprintf('Client id:    %s', $connection->clientId()));
        $output->writeln(\sprintf('Credential:   %s%s', $connection->credentialType()->value, null === $connection->credentialExpiresAt() ? '' : ', expires '.$connection->credentialExpiresAt()->format('Y-m-d')));
        $output->writeln(\sprintf('Sign-in:      tenant uses "%s"', $tenant->signInPolicy()->source->value));
        if ($connection->credentialExpiresSoon($this->clock->now())) {
            $output->writeln('<comment>The credential expires within 30 days (or has expired); renew it in the app registration.</comment>');
        }
        try {
            $this->directory->test($connection);
        } catch (DirectoryUnavailable $e) {
            $output->writeln('<error>'.OutputFormatter::escape($e->getMessage()).'</error>');

            return Command::FAILURE;
        }
        $output->writeln('<info>Credential accepted; Microsoft Graph answered with the app\'s permissions.</info>');

        return Command::SUCCESS;
    }
}
