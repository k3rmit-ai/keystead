<?php

declare(strict_types=1);

namespace Keystead\Tenancy\Command;

use Doctrine\DBAL\Exception\UniqueConstraintViolationException;
use Keystead\Crypto\RootKey\RootKeyUnavailable;
use Keystead\Shared\Settings\PlatformSettings;
use Keystead\Tenancy\Domain\AdminVisibility;
use Keystead\Tenancy\Domain\InvalidTenantPrefix;
use Keystead\Tenancy\Domain\TenantPrefix;
use Keystead\Tenancy\TenantProvisioner;
use Keystead\Tenancy\TenantRepository;
use Psr\Log\LoggerInterface;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Formatter\OutputFormatter;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

#[AsCommand(name: 'keystead:tenant:create', description: 'Create a tenant')]
final class TenantCreateCommand extends Command
{
    public function __construct(
        private readonly TenantRepository $tenants,
        private readonly TenantProvisioner $provisioner,
        private readonly PlatformSettings $settings,
        private readonly LoggerInterface $logger,
    ) {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this
            ->addArgument('prefix', InputArgument::REQUIRED, 'Login prefix: the NetBIOS domain name in PREFIX\user (1-15 characters)')
            ->addArgument('name', InputArgument::REQUIRED, 'Display name')
            ->addOption('admin-visibility', null, InputOption::VALUE_REQUIRED, 'Whether tenant admins can read all secrets: allow or deny (default: the installation default from keystead:setup, else deny)')
            ->setHelp(<<<'HELP'
                Creates an active tenant and its first key. Users of the tenant sign in as
                <info>PREFIX\username</info>. Needs the root key (docs/ops/keys.md).

                <info>--admin-visibility=allow</info> gives the tenant's administrators read access to
                every secret of the tenant (each access is audited). It can only be changed
                later on the server's command line, never through the web interface.
                HELP);
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        try {
            $prefix = TenantPrefix::fromString(self::stringArgument($input, 'prefix'));
        } catch (InvalidTenantPrefix $e) {
            $output->writeln('<error>'.$e->getMessage().'</error>');

            return Command::INVALID;
        }
        $visibilityValue = $input->getOption('admin-visibility') ?? $this->settings->get(PlatformSettings::ADMIN_VISIBILITY_DEFAULT) ?? AdminVisibility::Deny->value;
        $visibility = \is_string($visibilityValue) ? AdminVisibility::tryFrom($visibilityValue) : null;
        if (null === $visibility) {
            $output->writeln('<error>--admin-visibility must be "allow" or "deny".</error>');

            return Command::INVALID;
        }
        if (null !== $this->tenants->findByPrefix($prefix)) {
            $output->writeln(\sprintf('<error>A tenant with prefix %s already exists.</error>', $prefix));

            return Command::FAILURE;
        }

        try {
            $tenant = $this->provisioner->create($prefix, self::stringArgument($input, 'name'), $visibility);
        } catch (RootKeyUnavailable $e) {
            $output->writeln('<error>'.$e->getMessage().'</error>');

            return Command::FAILURE;
        } catch (\InvalidArgumentException $e) {
            $output->writeln('<error>'.$e->getMessage().'</error>');

            return Command::INVALID;
        } catch (UniqueConstraintViolationException) {
            $output->writeln(\sprintf('<error>A tenant with prefix %s already exists.</error>', $prefix));

            return Command::FAILURE;
        }

        $this->logger->notice('Tenant created', ['tenant' => $tenant->id()->value, 'prefix' => $prefix->value, 'admin_visibility' => $visibility->value]);
        $output->writeln(\sprintf('Created tenant %s (%s), id %s, admin visibility: %s.', $prefix, OutputFormatter::escape($tenant->name()), $tenant->id(), $visibility->value));

        return Command::SUCCESS;
    }

    private static function stringArgument(InputInterface $input, string $name): string
    {
        $value = $input->getArgument($name);

        return \is_string($value) ? $value : '';
    }
}
