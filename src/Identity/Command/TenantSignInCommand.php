<?php

declare(strict_types=1);

namespace Keystead\Identity\Command;

use Keystead\Audit\Actor;
use Keystead\Identity\Security\SignInPolicyRefused;
use Keystead\Identity\Security\SignInSettings;
use Keystead\Tenancy\Domain\AuthSource;
use Keystead\Tenancy\Domain\InvalidTenantPrefix;
use Keystead\Tenancy\Domain\SignInPolicy;
use Keystead\Tenancy\Domain\TenantPrefix;
use Keystead\Tenancy\TenantRepository;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

#[AsCommand(name: 'keystead:tenant:sign-in', description: 'Show or change how a tenant\'s users sign in')]
final class TenantSignInCommand extends Command
{
    public function __construct(
        private readonly TenantRepository $tenants,
        private readonly SignInSettings $settings,
    ) {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this
            ->addArgument('prefix', InputArgument::REQUIRED, 'Login prefix of the tenant')
            ->addOption('source', null, InputOption::VALUE_REQUIRED, 'local, active_directory, ldap or entra')
            ->addOption('extra-local-accounts', null, InputOption::VALUE_REQUIRED, 'on or off: with a directory, local accounts other than the emergency administrators may sign in')
            ->addOption('require-second-factor', null, InputOption::VALUE_REQUIRED, 'on or off: every user must set up a second factor')
            ->addOption('passkey-sign-in', null, InputOption::VALUE_REQUIRED, 'on or off: accounts with a passkey may sign in with it alone (user verification required)')
            ->addOption('min-password-length', null, InputOption::VALUE_REQUIRED, \sprintf('Minimum length of new local passwords (%d to %d)', SignInPolicy::MIN_PASSWORD_LENGTH, SignInPolicy::MAX_PASSWORD_LENGTH))
            ->setHelp(<<<'HELP'
                Without options the current settings are shown. Tenant administrators can
                change the same settings in the web interface (Sign-in settings).

                A tenant that signs in through a directory needs at least one active local
                tenant administrator with emergency access (keystead:account:emergency).
                Directory sources become available with their directory configuration.
                Every change is recorded in the tenant's and the platform's audit log.
                HELP);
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

        try {
            $source = self::option($input, 'source');
            $length = self::option($input, 'min-password-length');
            if (null !== $length && 1 !== preg_match('/^[0-9]{1,3}$/', $length)) {
                throw new \InvalidArgumentException('--min-password-length must be a number.');
            }
            $source = null === $source ? null : (AuthSource::tryFrom($source) ?? throw new \InvalidArgumentException('--source must be local, active_directory, ldap or entra.'));
            $extra = self::onOff($input, 'extra-local-accounts');
            $secondFactor = self::onOff($input, 'require-second-factor');
            $passkeys = self::onOff($input, 'passkey-sign-in');
            $length = null === $length ? null : (int) $length;
            // Validates the length before anything is locked.
            $tenant->signInPolicy()->with(minPasswordLength: $length);
        } catch (\InvalidArgumentException $e) {
            $output->writeln('<error>'.$e->getMessage().'</error>');

            return Command::INVALID;
        }

        if (null !== $source || null !== $extra || null !== $secondFactor || null !== $length || null !== $passkeys) {
            try {
                $changed = $this->settings->change(
                    $tenant,
                    static fn (SignInPolicy $current): SignInPolicy => $current->with($source, $extra, $secondFactor, $length, $passkeys),
                    Actor::cli(),
                );
            } catch (SignInPolicyRefused $e) {
                $output->writeln('<error>'.$e->getMessage().'</error>');

                return Command::FAILURE;
            }
            $output->writeln(\sprintf($changed ? 'Sign-in settings of %s changed.' : 'Sign-in settings of %s unchanged.', $prefix));
            $tenant = $this->tenants->findFresh($tenant->id()) ?? $tenant;
        }

        $policy = $tenant->signInPolicy();
        $output->writeln(\sprintf('Source:                 %s', $policy->source->value));
        $output->writeln(\sprintf('Extra local accounts:   %s', $policy->extraLocalAccounts ? 'on' : 'off'));
        $output->writeln(\sprintf('Second factor for all:  %s', $policy->requireSecondFactor ? 'on' : 'off'));
        $output->writeln(\sprintf('Minimum password length: %d', $policy->minPasswordLength));
        $output->writeln(\sprintf('Passkey sign-in:        %s', $policy->passkeySignIn ? 'on' : 'off'));

        return Command::SUCCESS;
    }

    private static function option(InputInterface $input, string $name): ?string
    {
        $value = $input->getOption($name);

        return \is_string($value) ? $value : null;
    }

    private static function onOff(InputInterface $input, string $name): ?bool
    {
        return match (self::option($input, $name)) {
            null => null,
            'on' => true,
            'off' => false,
            default => throw new \InvalidArgumentException(\sprintf('--%s must be on or off.', $name)),
        };
    }
}
