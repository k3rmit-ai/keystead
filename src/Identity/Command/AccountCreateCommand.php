<?php

declare(strict_types=1);

namespace Keystead\Identity\Command;

use Doctrine\DBAL\Exception\UniqueConstraintViolationException;
use Doctrine\ORM\EntityManagerInterface;
use Keystead\Audit\Actor;
use Keystead\Audit\AuditTrail;
use Keystead\Identity\Account\Account;
use Keystead\Identity\Account\AccountDirectory;
use Keystead\Identity\Account\PlatformAdmin;
use Keystead\Identity\Account\TenantRole;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Password\PasswordHasher;
use Keystead\Identity\Password\PasswordPolicy;
use Keystead\Tenancy\Login\InvalidLoginName;
use Psr\Clock\ClockInterface;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Input\StreamableInputInterface;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Question\Question;

#[AsCommand(name: 'keystead:account:create', description: 'Create a local account: a tenant user (DOMAIN\user) or, with --platform, a platform administrator')]
final class AccountCreateCommand extends Command
{
    public function __construct(
        private readonly EntityManagerInterface $entityManager,
        private readonly AccountDirectory $directory,
        private readonly PasswordHasher $passwords,
        private readonly AuditTrail $trail,
        private readonly ClockInterface $clock,
    ) {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this
            ->addArgument('login', InputArgument::REQUIRED, 'DOMAIN\user, or the administrator name with --platform')
            ->addOption('platform', null, InputOption::VALUE_NONE, 'Create a platform administrator')
            ->addOption('role', null, InputOption::VALUE_REQUIRED, 'Tenant role: tenant_admin, manager, user or read_only', TenantRole::User->value)
            ->addOption('display-name', null, InputOption::VALUE_REQUIRED, 'Display name (default: the user name)')
            ->addOption('password-stdin', null, InputOption::VALUE_NONE, 'Read the password from the first line of standard input instead of asking')
            ->setHelp(<<<'HELP'
                The password is asked for twice without echo, or read with --password-stdin.
                It is never accepted as an argument (other users could see it).

                Tenant administrators and platform administrators must set up two-step
                verification at their first sign-in.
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

        $password = $this->password($input, $output, $username);
        if (null === $password) {
            return Command::INVALID;
        }

        $now = $this->clock->now();
        $displayName = '' !== self::text($input->getOption('display-name')) ? self::text($input->getOption('display-name')) : $username;
        try {
            $hash = $this->passwords->hash($password);
            $account = $platform
                ? new PlatformAdmin($username, $displayName, $hash, $now)
                : new TenantUser($tenant->id(), $username, $displayName, $hash, $role, $now);
        } catch (\InvalidArgumentException $e) {
            $output->writeln('<error>'.$e->getMessage().'</error>');

            return Command::INVALID;
        } finally {
            sodium_memzero($password);
        }

        $setupCode = $platform || $role->requiresSecondFactor() ? $account->issueSetupCode($now) : null;
        try {
            $this->entityManager->wrapInTransaction(function () use ($account, $platform, $role): void {
                $this->entityManager->persist($account);
                $this->entityManager->flush();
                $this->audit($account, $platform, ['role' => $platform ? 'platform_admin' : $role->value]);
            });
        } catch (UniqueConstraintViolationException) {
            $output->writeln('<error>The account already exists.</error>');

            return Command::FAILURE;
        }

        $output->writeln(\sprintf('Created %s %s.', $platform ? 'platform administrator' : $role->value, $platform ? $username : $tenant->prefix()->value.'\\'.$username));
        if (null !== $setupCode) {
            $output->writeln(\sprintf('Setup code for two-step verification (valid 24 hours, give it to the person through another channel than the password): %s', $setupCode));
        }

        return Command::SUCCESS;
    }

    private function password(InputInterface $input, OutputInterface $output, string $username): ?string
    {
        if (true === $input->getOption('password-stdin')) {
            $stream = $input instanceof StreamableInputInterface ? $input->getStream() : null;
            $line = fgets($stream ?? \STDIN);
            $password = false === $line ? '' : rtrim($line, "\r\n");
        } else {
            $helper = $this->getHelper('question');
            \assert($helper instanceof \Symfony\Component\Console\Helper\QuestionHelper);
            $question = new Question('Password: ');
            $question->setHidden(true)->setHiddenFallback(false);
            $password = self::text($helper->ask($input, $output, $question));
            $repeat = new Question('Repeat the password: ');
            $repeat->setHidden(true)->setHiddenFallback(false);
            if (!hash_equals($password, self::text($helper->ask($input, $output, $repeat)))) {
                $output->writeln('<error>The passwords do not match.</error>');

                return null;
            }
        }

        $problem = PasswordPolicy::problem($password, $username);
        if (null !== $problem) {
            $output->writeln('<error>'.$problem.'</error>');

            return null;
        }

        return $password;
    }

    private static function text(mixed $value): string
    {
        return \is_string($value) ? $value : '';
    }

    /**
     * @param array<string, scalar|null> $context
     */
    private function audit(Account $account, bool $platform, array $context): void
    {
        if ($platform) {
            $this->trail->recordPlatformEvent('platform_admin.created', Actor::cli(), $context + ['username' => $account->username()], 'platform_admin', $account->id());
        } else {
            $this->trail->recordTenantEvent('account.created', Actor::cli(), $context + ['username' => $account->username()], 'user', $account->id());
        }
    }
}
