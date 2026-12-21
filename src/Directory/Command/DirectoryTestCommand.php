<?php

declare(strict_types=1);

namespace Keystead\Directory\Command;

use Keystead\Audit\Actor;
use Keystead\Audit\AuditTrail;
use Keystead\Directory\DirectoryConnections;
use Keystead\Directory\LdapDirectory;
use Keystead\Identity\Command\PasswordPrompt;
use Keystead\Identity\Directory\DirectoryUnavailable;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\InvalidTenantPrefix;
use Keystead\Tenancy\Domain\TenantPrefix;
use Keystead\Tenancy\TenantRepository;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Formatter\OutputFormatter;
use Symfony\Component\Console\Helper\QuestionHelper;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

#[AsCommand(name: 'keystead:directory:test', description: 'Show a tenant\'s directory connection, test it, and optionally look up or sign in a user')]
final class DirectoryTestCommand extends Command
{
    public function __construct(
        private readonly TenantRepository $tenants,
        private readonly TenantContext $context,
        private readonly DirectoryConnections $connections,
        private readonly LdapDirectory $directory,
        private readonly AuditTrail $trail,
    ) {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this
            ->addArgument('prefix', InputArgument::REQUIRED, 'Login prefix of the tenant')
            ->addOption('user', null, InputOption::VALUE_REQUIRED, 'Look up this sign-in name')
            ->addOption('check-password', null, InputOption::VALUE_NONE, 'Also check the user\'s password (asked, or from standard input with --password-stdin)')
            ->addOption('password-stdin', null, InputOption::VALUE_NONE, 'Read the user\'s password from the first line of standard input')
            ->setHelp('Nothing is created or changed in Keystead; a password check is recorded in the audit log.');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $value = $input->getArgument('prefix');
        try {
            $prefix = TenantPrefix::fromString(\is_string($value) ? $value : '');
        } catch (InvalidTenantPrefix $e) {
            $output->writeln('<error>'.$e->getMessage().'</error>');

            return Command::INVALID;
        }
        $tenant = $this->tenants->findByPrefix($prefix);
        if (null === $tenant) {
            $output->writeln(\sprintf('<error>No tenant with prefix %s.</error>', $prefix));

            return Command::FAILURE;
        }
        $this->context->enter($tenant->id());
        $connection = $this->connections->current();
        if (null === $connection) {
            $output->writeln('<error>The tenant has no directory connection (keystead:directory:configure).</error>');

            return Command::FAILURE;
        }

        $output->writeln(\sprintf('Type:       %s%s', $connection->type()->value, $connection->isActiveDirectory() ? ' (beta)' : ''));
        $output->writeln(\sprintf('Servers:    %s (%s)', implode(', ', $connection->hosts()), $connection->transport()->value));
        $output->writeln(\sprintf('CA:         %s', null === $connection->caCertificates() ? 'system CAs' : 'own CA certificates'));
        $output->writeln(\sprintf('Bind DN:    %s', OutputFormatter::escape($connection->bindDn())));
        $output->writeln(\sprintf('Base DN:    %s', OutputFormatter::escape($connection->baseDn())));
        $output->writeln(\sprintf('Users:      %s, sign-in name in %s, id in %s', OutputFormatter::escape($connection->userFilter()), $connection->loginAttribute(), $connection->idAttribute()));
        $output->writeln(\sprintf('Sign-in:    tenant uses "%s"', $tenant->signInPolicy()->source->value));

        try {
            $client = $this->directory->open($connection);
        } catch (DirectoryUnavailable $e) {
            $output->writeln('<error>Connection failed: '.OutputFormatter::escape($e->getMessage()).'</error>');

            return Command::FAILURE;
        }
        try {
            $output->writeln(\sprintf('<info>Connected to %s, service account accepted.</info>', $client->server));
            $username = $input->getOption('user');
            if (!\is_string($username) || '' === $username) {
                return Command::SUCCESS;
            }
            $user = $this->directory->find($client, $connection, $username);
            if (null === $user) {
                $output->writeln('<error>No single user with that sign-in name.</error>');

                return Command::FAILURE;
            }
            $output->writeln(\sprintf('User:       %s', OutputFormatter::escape($user->dn)));
            $output->writeln(\sprintf('  id:       %s', $user->identity->externalId));
            $output->writeln(\sprintf('  name:     %s (%s)', OutputFormatter::escape($user->identity->username), OutputFormatter::escape($user->identity->displayName)));
            $output->writeln(\sprintf('  e-mail:   %s', OutputFormatter::escape($user->identity->email ?? '–')));
            $output->writeln(\sprintf('  state:    %s', $user->usable ? 'can sign in' : 'disabled, locked or expired in the directory'));
            if (true !== $input->getOption('check-password')) {
                return $user->usable ? Command::SUCCESS : Command::FAILURE;
            }

            $helper = $this->getHelper('question');
            \assert($helper instanceof QuestionHelper);
            $password = PasswordPrompt::ask($helper, $input, $output, 'Password of '.$username, true === $input->getOption('password-stdin'));
            if (null === $password) {
                return Command::INVALID;
            }
            try {
                $ok = $user->usable && $client->checkPassword($user->dn, $password);
            } finally {
                sodium_memzero($password);
            }
            $this->trail->recordTenantEvent('directory.test_sign_in', Actor::cli(), ['username' => $user->identity->username, 'succeeded' => $ok]);
            $output->writeln($ok ? '<info>Password accepted.</info>' : '<error>Password refused.</error>');

            return $ok ? Command::SUCCESS : Command::FAILURE;
        } catch (DirectoryUnavailable $e) {
            $output->writeln('<error>'.OutputFormatter::escape($e->getMessage()).'</error>');

            return Command::FAILURE;
        } finally {
            $client->close();
        }
    }
}
