<?php

declare(strict_types=1);

namespace Keystead\Directory\Command;

use Keystead\Directory\DirectoryConnections;
use Keystead\Directory\DirectoryGroups;
use Keystead\Directory\DirectoryMappings;
use Keystead\Directory\LdapDirectory;
use Keystead\Identity\Directory\DirectoryUnavailable;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\TenantRepository;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Formatter\OutputFormatter;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

#[AsCommand(name: 'keystead:directory:groups', description: 'List a tenant\'s directory groups and mappings, or preview what a user gets')]
final class DirectoryGroupsCommand extends Command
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
            ->addOption('search', null, InputOption::VALUE_REQUIRED, 'Only directory groups whose name contains this')
            ->addOption('user', null, InputOption::VALUE_REQUIRED, 'Preview: the groups of this sign-in name and the role and groups they give')
            ->setHelp('Reads the directory only; nothing changes.');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        if (null === $this->enterTenant($input, $output, $this->tenants, $this->context)) {
            return Command::FAILURE;
        }
        $connection = $this->connections->current();
        if (null === $connection) {
            $output->writeln('<error>The tenant has no directory connection (keystead:directory:configure).</error>');

            return Command::FAILURE;
        }
        $mappings = $this->mappings->all();
        $output->writeln(\sprintf('Groups:   %s below %s, members by %s', OutputFormatter::escape($connection->groupFilter()), OutputFormatter::escape($connection->groupBaseDn()), $connection->membershipLookup()->value));
        $output->writeln('Mapped:');
        foreach ($mappings as $mapping) {
            $output->writeln(\sprintf('  %s  role: %s, Keystead group: %s', OutputFormatter::escape($mapping->directoryGroupName()), $mapping->role()->value ?? '–', OutputFormatter::escape($mapping->group()?->name() ?? '–')));
        }
        if ([] === $mappings) {
            $output->writeln('  (none: roles are set in Keystead, no groups are mirrored)');
        }

        try {
            $client = $this->directory->open($connection);
        } catch (DirectoryUnavailable $e) {
            $output->writeln('<error>Connection failed: '.OutputFormatter::escape($e->getMessage()).'</error>');

            return Command::FAILURE;
        }
        try {
            $username = $input->getOption('user');
            if (\is_string($username) && '' !== $username) {
                $user = $this->directory->find($client, $connection, $username);
                if (null === $user) {
                    $output->writeln('<error>No single user with that sign-in name.</error>');

                    return Command::FAILURE;
                }
                $ids = $this->groups->groupsOf($client, $connection, $user);
                $mapped = array_filter($mappings, static fn ($m): bool => \in_array($m->directoryGroupId(), $ids, true));
                $output->writeln(\sprintf('%s is in %d directory group(s), %d of them mapped:', OutputFormatter::escape($user->identity->username), \count($ids), \count($mapped)));
                foreach ($mapped as $mapping) {
                    $output->writeln('  '.OutputFormatter::escape($mapping->directoryGroupName()));
                }
                $assignment = DirectoryMappings::assignment($mappings, $ids);
                $output->writeln(\sprintf('Role:     %s', $assignment->role->value ?? 'set in Keystead (no role mappings)'));
                $output->writeln(\sprintf('Groups:   %d Keystead group(s) mirrored', \count($assignment->groupIds)));

                return Command::SUCCESS;
            }
            $search = $input->getOption('search');
            $found = $this->groups->search($client, $connection, \is_string($search) ? $search : '', 100);
            $output->writeln(\sprintf('Directory groups (%d%s):', \count($found), 100 === \count($found) ? ', first 100' : ''));
            foreach ($found as $group) {
                $output->writeln(\sprintf('  %s  <comment>%s</comment>', OutputFormatter::escape($group->name), OutputFormatter::escape($group->dn)));
            }

            return Command::SUCCESS;
        } catch (DirectoryUnavailable $e) {
            $output->writeln('<error>'.OutputFormatter::escape($e->getMessage()).'</error>');

            return Command::FAILURE;
        } finally {
            $client->close();
        }
    }
}
