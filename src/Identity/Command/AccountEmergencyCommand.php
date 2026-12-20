<?php

declare(strict_types=1);

namespace Keystead\Identity\Command;

use Keystead\Audit\Actor;
use Keystead\Identity\Account\AccountDirectory;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Security\SignInPolicyRefused;
use Keystead\Identity\Security\SignInSettings;
use Keystead\Tenancy\Login\InvalidLoginName;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;

#[AsCommand(name: 'keystead:account:emergency', description: 'Grant or revoke emergency access (local sign-in in a directory tenant) for a tenant administrator')]
final class AccountEmergencyCommand extends Command
{
    public function __construct(
        private readonly AccountDirectory $directory,
        private readonly SignInSettings $settings,
    ) {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this
            ->addArgument('login', InputArgument::REQUIRED, 'DOMAIN\user of a local tenant administrator')
            ->addArgument('access', InputArgument::REQUIRED, 'on or off')
            ->setHelp('A tenant that signs in through a directory keeps at least one active administrator with emergency access. Every change is audited.');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $access = $input->getArgument('access');
        if ('on' !== $access && 'off' !== $access) {
            $output->writeln('<error>The access must be "on" or "off".</error>');

            return Command::INVALID;
        }
        try {
            $login = $input->getArgument('login');
            [$tenant, $account] = $this->directory->find(\is_string($login) ? $login : '', false);
        } catch (InvalidLoginName) {
            $output->writeln('<error>Give the account as DOMAIN\user.</error>');

            return Command::INVALID;
        }
        if (null === $tenant || !$account instanceof TenantUser) {
            $output->writeln('<error>No such account.</error>');

            return Command::FAILURE;
        }

        try {
            $changed = $this->settings->setEmergencyAccess($tenant, $account, 'on' === $access, Actor::cli());
        } catch (\InvalidArgumentException $e) {
            $output->writeln('<error>'.$e->getMessage().'</error>');

            return $e instanceof SignInPolicyRefused ? Command::FAILURE : Command::INVALID;
        }
        $output->writeln(\sprintf('Emergency access %s %s.', $changed ? 'is now' : 'already is', $access));

        return Command::SUCCESS;
    }
}
