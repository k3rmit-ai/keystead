<?php

declare(strict_types=1);

namespace Keystead\Identity\Command;

use Keystead\Identity\Account\AccountDirectory;
use Keystead\Identity\Account\AccountExists;
use Keystead\Identity\Account\AccountFactory;
use Keystead\Identity\Account\TenantRole;
use Keystead\Tenancy\Login\InvalidLoginName;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Helper\QuestionHelper;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

#[AsCommand(name: 'keystead:account:create', description: 'Create a local account: a tenant user (DOMAIN\user) or, with --platform, a platform administrator')]
final class AccountCreateCommand extends Command
{
    public function __construct(
        private readonly AccountDirectory $directory,
        private readonly AccountFactory $accounts,
    ) {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this
            ->addArgument('login', InputArgument::REQUIRED, 'DOMAIN\user, or the administrator name with --platform')
            ->addOption('platform', null, InputOption::VALUE_NONE, 'Create a platform administrator')
            ->addOption('role', null, InputOption::VALUE_REQUIRED, 'Tenant role: tenant_admin, manager, user or read_only', TenantRole::User->value)
            ->addOption('emergency', null, InputOption::VALUE_NONE, 'Tenant administrators only: can always sign in locally, even when the tenant signs in through a directory')
            ->addOption('display-name', null, InputOption::VALUE_REQUIRED, 'Display name (default: the user name)')
            ->addOption('password-stdin', null, InputOption::VALUE_NONE, 'Read the password from the first line of standard input instead of asking')
            ->setHelp(<<<'HELP'
                The password is asked for twice without echo, or read with --password-stdin.
                It is never accepted as an argument (other users could see it).

                Tenant administrators and platform administrators must set up two-step
                verification at their first sign-in, with the setup code printed here.

                In a tenant that signs in through a directory, only local accounts with
                emergency access (--emergency) can sign in locally, unless the tenant
                allows extra local accounts (keystead:tenant:sign-in).
                HELP);
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $login = self::text($input->getArgument('login'));
        $platform = true === $input->getOption('platform');
        $role = TenantRole::tryFrom(self::text($input->getOption('role')));
        if (null === $role) {
            $output->writeln('<error>--role must be tenant_admin, manager, user or read_only.</error>');

            return Command::INVALID;
        }
        $emergency = true === $input->getOption('emergency');
        if ($emergency && ($platform || TenantRole::TenantAdmin !== $role)) {
            $output->writeln('<error>--emergency needs --role=tenant_admin and a tenant account.</error>');

            return Command::INVALID;
        }

        try {
            [$tenant, $existing] = $this->directory->find($login, $platform);
        } catch (InvalidLoginName) {
            $output->writeln('<error>Give the account as DOMAIN\user (or use --platform).</error>');

            return Command::INVALID;
        }
        if (!$platform && null === $tenant) {
            $output->writeln('<error>No tenant with that prefix.</error>');

            return Command::FAILURE;
        }
        if (null !== $existing) {
            $output->writeln('<error>The account already exists.</error>');

            return Command::FAILURE;
        }
        $username = $platform ? $login : substr($login, (int) strpos($login, '\\') + 1);

        $helper = $this->getHelper('question');
        \assert($helper instanceof QuestionHelper);
        $password = PasswordPrompt::ask($helper, $input, $output, 'Password', true === $input->getOption('password-stdin'));
        if (null === $password) {
            return Command::INVALID;
        }

        $displayName = self::text($input->getOption('display-name'));
        try {
            [, $code] = $platform
                ? $this->accounts->createPlatformAdmin($username, $displayName, $password)
                : $this->accounts->createTenantUser($tenant, $username, $displayName, $password, $role, $emergency);
        } catch (\InvalidArgumentException $e) {
            $output->writeln('<error>'.$e->getMessage().'</error>');

            return Command::INVALID;
        } catch (AccountExists) {
            $output->writeln('<error>The account already exists.</error>');

            return Command::FAILURE;
        } finally {
            sodium_memzero($password);
        }

        $output->writeln(\sprintf('Created %s %s.', $platform ? 'platform administrator' : $role->value, $platform ? $username : $tenant->prefix()->value.'\\'.$username));
        if (null !== $code) {
            $output->writeln(\sprintf('Setup code for two-step verification (valid 24 hours, give it to the person through another channel than the password): %s', $code));
        }

        return Command::SUCCESS;
    }

    private static function text(mixed $value): string
    {
        return \is_string($value) ? $value : '';
    }
}
