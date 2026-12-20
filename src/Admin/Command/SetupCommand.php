<?php

declare(strict_types=1);

namespace Keystead\Admin\Command;

use Doctrine\DBAL\Exception\UniqueConstraintViolationException;
use Doctrine\ORM\EntityManagerInterface;
use Keystead\Audit\Actor;
use Keystead\Audit\AuditTrail;
use Keystead\Crypto\RootKey\RootKeyFile;
use Keystead\Crypto\RootKey\RootKeyProvider;
use Keystead\Crypto\RootKey\RootKeyUnavailable;
use Keystead\Identity\Account\Account;
use Keystead\Identity\Account\AccountExists;
use Keystead\Identity\Account\AccountFactory;
use Keystead\Identity\Account\PlatformAdmin;
use Keystead\Identity\Account\TenantRole;
use Keystead\Identity\Command\PasswordPrompt;
use Keystead\Identity\Password\PasswordPolicy;
use Keystead\Shared\Settings\PlatformSettings;
use Keystead\Tenancy\Domain\AdminVisibility;
use Keystead\Tenancy\Domain\InvalidTenantPrefix;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tenancy\Domain\TenantId;
use Keystead\Tenancy\Domain\TenantPrefix;
use Keystead\Tenancy\TenantProvisioner;
use Keystead\Tenancy\TenantRepository;
use Keystead\Update\Database\MigrationStatus;
use Psr\Clock\ClockInterface;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Helper\QuestionHelper;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Question\ChoiceQuestion;
use Symfony\Component\Console\Question\Question;

#[AsCommand(name: 'keystead:setup', description: 'Set up a new installation: root key backup, admin visibility default, platform administrator, first tenant and its administrator')]
final class SetupCommand extends Command
{
    public function __construct(
        private readonly EntityManagerInterface $entityManager,
        private readonly MigrationStatus $migrations,
        private readonly RootKeyProvider $rootKeys,
        private readonly PlatformSettings $settings,
        private readonly AccountFactory $accounts,
        private readonly TenantProvisioner $provisioner,
        private readonly TenantRepository $tenants,
        private readonly AuditTrail $trail,
        private readonly ClockInterface $clock,
    ) {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this
            ->addOption('admin-visibility', null, InputOption::VALUE_REQUIRED, 'Installation default: may tenant administrators read all secrets of their tenant? allow or deny')
            ->addOption('platform-admin', null, InputOption::VALUE_REQUIRED, 'User name of the platform administrator')
            ->addOption('tenant-prefix', null, InputOption::VALUE_REQUIRED, 'Login prefix of the first tenant (its NetBIOS domain name)')
            ->addOption('tenant-name', null, InputOption::VALUE_REQUIRED, 'Display name of the first tenant')
            ->addOption('tenant-admin', null, InputOption::VALUE_REQUIRED, 'User name of the first tenant\'s emergency administrator', 'admin')
            ->addOption('root-key-backed-up', null, InputOption::VALUE_NONE, 'Confirm without the check that an offline copy of the root key exists (unattended setups)')
            ->addOption('passwords-stdin', null, InputOption::VALUE_NONE, 'Read the two passwords (platform administrator, then tenant administrator) as lines from standard input')
            ->setHelp(<<<'HELP'
                Run once after installing. Every value can be given as an option for unattended
                setups; missing values are asked for. Passwords are asked for without echo or
                read from standard input with --passwords-stdin, never taken as arguments.

                Nothing is written until all input has been checked, and then everything is
                written in one transaction. Running it again on a set-up installation changes
                nothing; use keystead:tenant:create and keystead:account:create instead.
                HELP);
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $completed = $this->settings->get(PlatformSettings::SETUP_COMPLETED_AT);
        if (null !== $completed) {
            $output->writeln(\sprintf('This installation was already set up (%s UTC). Nothing to do.', $completed));

            return Command::SUCCESS;
        }
        if ($this->migrations->pending() > 0) {
            $output->writeln('<error>The database is not up to date. Run keystead:release:prepare first.</error>');

            return Command::FAILURE;
        }
        try {
            $ring = $this->rootKeys->ring();
        } catch (RootKeyUnavailable $e) {
            $output->writeln('<error>'.$e->getMessage().'</error>');

            return Command::FAILURE;
        }
        $fromStdin = true === $input->getOption('passwords-stdin');
        if ($fromStdin && $input->isInteractive()) {
            $output->writeln('<error>--passwords-stdin needs --no-interaction (and every value as an option).</error>');

            return Command::INVALID;
        }
        $helper = $this->getHelper('question');
        \assert($helper instanceof QuestionHelper);

        // 1. Root key backup.
        $output->writeln(\sprintf('Root key: %s (id %s).', $this->rootKeys->path(), $ring->primary()->id));
        $output->writeln('Without it every secret stored in Keystead is lost. It is not part of any backup.');
        $backup = 'checked';
        if (true === $input->getOption('root-key-backed-up')) {
            $backup = 'asserted';
            $output->writeln('<comment>Offline copy of the root key confirmed by option, not checked.</comment>');
        } elseif (!$this->confirmBackup($helper, $input, $output, substr(RootKeyFile::line($ring->primary()->key), \strlen(RootKeyFile::PREFIX)))) {
            $output->writeln('<error>Store an offline copy of the root key (docs/ops/keys.md), then run the setup again.</error>');

            return Command::FAILURE;
        }

        // 2. Values.
        $visibility = AdminVisibility::tryFrom($this->value($helper, $input, $output, 'admin-visibility', new ChoiceQuestion('May tenant administrators read all secrets of their tenant (default for new tenants)?', ['deny', 'allow'], 'deny')));
        if (null === $visibility) {
            $output->writeln('<error>--admin-visibility must be "allow" or "deny".</error>');

            return Command::INVALID;
        }
        $platformAdmin = $this->value($helper, $input, $output, 'platform-admin', new Question('User name of the platform administrator: '));
        try {
            $prefix = TenantPrefix::fromString($this->value($helper, $input, $output, 'tenant-prefix', new Question('Login prefix of the first tenant (NetBIOS domain name, e.g. ACME): ')));
        } catch (InvalidTenantPrefix $e) {
            $output->writeln('<error>'.$e->getMessage().'</error>');

            return Command::INVALID;
        }
        $tenantName = $this->value($helper, $input, $output, 'tenant-name', new Question('Display name of the first tenant: ', $prefix->value));
        $tenantAdmin = $this->value($helper, $input, $output, 'tenant-admin', new Question('User name of its emergency administrator [admin]: ', 'admin'));

        $problem = self::checkNames($platformAdmin, $tenantAdmin, $tenantName, $prefix);
        if (null === $problem && null !== $this->tenants->findByPrefix($prefix)) {
            $problem = \sprintf('A tenant with prefix %s already exists.', $prefix);
        }
        if (null !== $problem) {
            $output->writeln('<error>'.$problem.'</error>');

            return Command::INVALID;
        }

        $platformPassword = PasswordPrompt::ask($helper, $input, $output, 'Password for platform administrator '.$platformAdmin, $fromStdin);
        $tenantPassword = null === $platformPassword ? null : PasswordPrompt::ask($helper, $input, $output, 'Password for '.$prefix.'\\'.$tenantAdmin, $fromStdin);
        if (null === $platformPassword || null === $tenantPassword) {
            return Command::INVALID;
        }
        if (hash_equals($platformPassword, $tenantPassword)) {
            $output->writeln('<error>Use different passwords for the platform administrator and the tenant administrator.</error>');

            return Command::INVALID;
        }
        foreach ([[$platformPassword, $platformAdmin], [$tenantPassword, $tenantAdmin]] as [$password, $username]) {
            $policy = PasswordPolicy::problem($password, $username);
            if (null !== $policy) {
                $output->writeln(\sprintf('<error>Password for %s: %s</error>', $username, $policy));

                return Command::INVALID;
            }
        }

        // 3. Everything in one transaction. Claiming "setup completed" first
        // makes a concurrent second setup fail instead of running twice.
        try {
            [$platformCode, $tenant, $tenantCode] = $this->entityManager->wrapInTransaction(function () use ($visibility, $platformAdmin, $platformPassword, $prefix, $tenantName, $tenantAdmin, $tenantPassword, $backup): array {
                if (!$this->settings->claim(PlatformSettings::SETUP_COMPLETED_AT, $this->clock->now()->setTimezone(new \DateTimeZone('UTC'))->format('Y-m-d H:i:s'))) {
                    throw new \RuntimeException('Another setup completed in the meantime; nothing was changed.');
                }
                $this->settings->set(PlatformSettings::ADMIN_VISIBILITY_DEFAULT, $visibility->value);
                [, $platformCode] = $this->accounts->createPlatformAdmin($platformAdmin, $platformAdmin, $platformPassword);
                $tenant = $this->provisioner->create($prefix, $tenantName, $visibility);
                [, $tenantCode] = $this->accounts->createTenantUser($tenant, $tenantAdmin, $tenantAdmin, $tenantPassword, TenantRole::TenantAdmin, emergencyAccess: true);
                $this->trail->recordPlatformEvent('platform.setup_completed', Actor::cli(), ['admin_visibility_default' => $visibility->value, 'first_tenant' => $prefix->value, 'root_key_backup' => $backup]);

                return [$platformCode, $tenant, $tenantCode];
            });
        } catch (AccountExists|UniqueConstraintViolationException) {
            $output->writeln('<error>An account or tenant with these names already exists; nothing was changed.</error>');

            return Command::FAILURE;
        } catch (RootKeyUnavailable|\RuntimeException $e) {
            $output->writeln('<error>'.$e->getMessage().'</error>');

            return Command::FAILURE;
        } finally {
            sodium_memzero($platformPassword);
            sodium_memzero($tenantPassword);
        }

        $output->writeln('');
        $output->writeln('<info>Keystead is set up.</info>');
        $output->writeln(\sprintf('  Admin visibility default: %s', $visibility->value));
        $output->writeln(\sprintf('  Platform administrator:   %s, sign in at /platform/login, setup code %s', $platformAdmin, $platformCode));
        $output->writeln(\sprintf('  First tenant:             %s (%s)', $tenant->prefix(), $tenant->name()));
        $output->writeln(\sprintf('  Tenant administrator:     %s\\%s, sign in at /login, setup code %s', $tenant->prefix(), $tenantAdmin, $tenantCode));
        $output->writeln('Both administrators set up two-step verification at their first sign-in with their setup code (valid 24 hours).');
        $output->writeln('Hand each code over separately from the password, and do not keep this output in logs.');

        return Command::SUCCESS;
    }

    private function confirmBackup(QuestionHelper $helper, InputInterface $input, OutputInterface $output, #[\SensitiveParameter] string $expected): bool
    {
        if (!$input->isInteractive()) {
            $output->writeln('<error>Confirm the root key backup interactively, or pass --root-key-backed-up.</error>');

            return false;
        }
        for ($attempt = 0; $attempt < 3; ++$attempt) {
            $question = new Question(\sprintf('Enter the key from your offline copy (everything after "%s"): ', RootKeyFile::PREFIX));
            $question->setHidden(true)->setHiddenFallback(false);
            $answer = $helper->ask($input, $output, $question);
            if (\is_string($answer) && hash_equals($expected, (string) preg_replace('/\s+/', '', $answer))) {
                $output->writeln('Offline copy confirmed.');

                return true;
            }
            $output->writeln('<comment>That does not match the root key.</comment>');
        }

        return false;
    }

    private function value(QuestionHelper $helper, InputInterface $input, OutputInterface $output, string $option, Question $question): string
    {
        $value = $input->getOption($option);
        if (\is_string($value) && '' !== trim($value) && ('tenant-admin' !== $option || $input->hasParameterOption('--tenant-admin') || !$input->isInteractive())) {
            return trim($value);
        }
        $answer = $helper->ask($input, $output, $question);

        return \is_string($answer) ? trim($answer) : (\is_string($value) ? $value : '');
    }

    private static function checkNames(string $platformAdmin, string $tenantAdmin, string $tenantName, TenantPrefix $prefix): ?string
    {
        try {
            new PlatformAdmin($platformAdmin, $platformAdmin, 'check', new \DateTimeImmutable());
            new PlatformAdmin($tenantAdmin, $tenantAdmin, 'check', new \DateTimeImmutable());
            new Tenant(TenantId::generate(), $prefix, $tenantName, AdminVisibility::Deny, new \DateTimeImmutable());
        } catch (\InvalidArgumentException $e) {
            return $e->getMessage();
        }
        if ('' === $platformAdmin || mb_strlen($platformAdmin) > Account::MAX_USERNAME_LENGTH) {
            return 'Give the platform administrator a user name.';
        }

        return null;
    }
}
