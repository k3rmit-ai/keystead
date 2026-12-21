<?php

declare(strict_types=1);

namespace Keystead\Directory\Command;

use Keystead\Audit\Actor;
use Keystead\Directory\DirectoryConnections;
use Keystead\Directory\DirectoryGroups;
use Keystead\Directory\DirectoryMappings;
use Keystead\Directory\LdapDirectory;
use Keystead\Identity\Account\TenantRole;
use Keystead\Identity\Directory\DirectoryUnavailable;
use Keystead\Identity\Group\GroupExists;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\TenantRepository;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Formatter\OutputFormatter;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

#[AsCommand(name: 'keystead:directory:map', description: 'Map a directory group to a role and/or mirror it as a Keystead group, or remove a mapping')]
final class DirectoryMapCommand extends Command
{
    use EntersTenant;

    public function __construct(
        private readonly TenantRepository $tenants,
        private readonly TenantContext $context,
        private readonly DirectoryConnections $connections,
        private readonly LdapDirectory $directory,
        private readonly DirectoryGroups $groups,
        private readonly DirectoryMappings $mappings,
    ) {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this
            ->addArgument('prefix', InputArgument::REQUIRED, 'Login prefix of the tenant')
            ->addArgument('group', InputArgument::REQUIRED, 'Name of the directory group')
            ->addOption('role', null, InputOption::VALUE_REQUIRED, 'Members get this role: tenant_admin, manager, user or read_only')
            ->addOption('import', null, InputOption::VALUE_NONE, 'Mirror the group in Keystead (rights can be granted to it)')
            ->addOption('as', null, InputOption::VALUE_REQUIRED, 'Name of the mirroring Keystead group, when the directory name is taken')
            ->addOption('remove', null, InputOption::VALUE_NONE, 'Remove the mapping (and the mirroring Keystead group)')
            ->setHelp(<<<'HELP'
                Once any directory group gives a role, roles of directory accounts come from
                the directory: the strongest role of a person's mapped groups, "user" for
                people in none of them. Changes apply at the next synchronisation (every
                15 minutes, or keystead:directory:sync) or sign-in.

                  keystead:directory:map ACME keystead-admins --role=tenant_admin
                  keystead:directory:map ACME it-operations --import --role=manager
                HELP);
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        if (null === $this->enterTenant($input, $output, $this->tenants, $this->context)) {
            return Command::FAILURE;
        }
        $value = $input->getArgument('group');
        $name = \is_string($value) ? $value : '';
        if (true === $input->getOption('remove')) {
            foreach ($this->mappings->all() as $mapping) {
                if (0 === strcasecmp($mapping->directoryGroupName(), trim($name))) {
                    $this->mappings->unmap($mapping, Actor::cli());
                    $output->writeln(\sprintf('Mapping of %s removed.', OutputFormatter::escape($mapping->directoryGroupName())));

                    return Command::SUCCESS;
                }
            }
            $output->writeln('<error>No mapping for that directory group.</error>');

            return Command::FAILURE;
        }

        $roleOption = $input->getOption('role');
        $role = \is_string($roleOption) ? TenantRole::tryFrom($roleOption) : null;
        if (\is_string($roleOption) && null === $role) {
            $output->writeln('<error>--role must be tenant_admin, manager, user or read_only.</error>');

            return Command::INVALID;
        }
        $connection = $this->connections->current();
        if (null === $connection) {
            $output->writeln('<error>The tenant has no directory connection (keystead:directory:configure).</error>');

            return Command::FAILURE;
        }
        try {
            $client = $this->directory->open($connection);
            try {
                $group = $this->groups->findByName($client, $connection, $name);
            } finally {
                $client->close();
            }
        } catch (DirectoryUnavailable $e) {
            $output->writeln('<error>'.OutputFormatter::escape($e->getMessage()).'</error>');

            return Command::FAILURE;
        }
        if (null === $group) {
            $output->writeln('<error>No single directory group with that name (see keystead:directory:groups).</error>');

            return Command::FAILURE;
        }
        $as = $input->getOption('as');
        try {
            $mapping = $this->mappings->map($group, $role, true === $input->getOption('import'), \is_string($as) ? $as : null, Actor::cli());
        } catch (GroupExists) {
            $output->writeln('<error>A Keystead group with that name exists; choose another with --as.</error>');

            return Command::FAILURE;
        } catch (\InvalidArgumentException $e) {
            $output->writeln('<error>'.$e->getMessage().'</error>');

            return Command::INVALID;
        }
        $output->writeln(\sprintf('%s mapped: role %s, Keystead group %s.', OutputFormatter::escape($group->dn), $mapping->role()->value ?? '–', OutputFormatter::escape($mapping->group()?->name() ?? '–')));

        return Command::SUCCESS;
    }
}
