<?php

declare(strict_types=1);

namespace Keystead\Directory\Command;

use Keystead\Audit\Actor;
use Keystead\Directory\DirectoryInspector;
use Keystead\Directory\DirectoryMappings;
use Keystead\Directory\Domain\DirectoryConnection;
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
        private readonly DirectoryInspector $inspector,
        private readonly DirectoryMappings $mappings,
    ) {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this
            ->addArgument('prefix', InputArgument::REQUIRED, 'Login prefix of the tenant')
            ->addOption('search', null, InputOption::VALUE_REQUIRED, 'Only directory groups whose name contains this (Entra ID: starts with)')
            ->addOption('user', null, InputOption::VALUE_REQUIRED, 'Preview: the groups of this sign-in name and the role and groups they give')
            ->setHelp('Reads the directory only; nothing changes.');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        if (null === $this->enterTenant($input, $output, $this->tenants, $this->context)) {
            return Command::FAILURE;
        }
        $connection = $this->inspector->connection();
        if (null === $connection) {
            $output->writeln('<error>The tenant has no directory connection (keystead:directory:configure or keystead:entra:configure).</error>');

            return Command::FAILURE;
        }
        $mappings = $this->mappings->all();
        if ($connection instanceof DirectoryConnection) {
            $output->writeln(\sprintf('Groups:   %s below %s, members by %s', OutputFormatter::escape($connection->groupFilter()), OutputFormatter::escape($connection->groupBaseDn()), $connection->membershipLookup()->value));
        } else {
            $output->writeln(\sprintf('Groups:   Microsoft Entra ID %s (nested groups resolved by Graph)', $connection->entraTenantId()));
        }
        $output->writeln('Mapped:');
        foreach ($mappings as $mapping) {
            $output->writeln(\sprintf('  %s  role: %s, Keystead group: %s', OutputFormatter::escape($mapping->directoryGroupName()), $mapping->role()->value ?? '–', OutputFormatter::escape($mapping->group()?->name() ?? '–')));
        }
        if ([] === $mappings) {
            $output->writeln('  (none: roles are set in Keystead, no groups are mirrored)');
        }

        try {
            $username = $input->getOption('user');
            if (\is_string($username) && '' !== $username) {
                $preview = $this->inspector->previewUser($username, null, Actor::cli());
                if (null === $preview) {
                    $output->writeln('<error>No single user with that sign-in name.</error>');

                    return Command::FAILURE;
                }
                $output->writeln(\sprintf('%s is in %d directory group(s), %d of them mapped:', OutputFormatter::escape($preview->user->identity->username), $preview->groupCount, \count($preview->mappedGroups)));
                foreach ($preview->mappedGroups as $name) {
                    $output->writeln('  '.OutputFormatter::escape($name));
                }
                $output->writeln(\sprintf('Role:     %s', $preview->assignment->role->value ?? 'set in Keystead (no role mappings)'));
                $output->writeln(\sprintf('Groups:   %d Keystead group(s) mirrored', \count($preview->assignment->groupIds)));

                return Command::SUCCESS;
            }
            $search = $input->getOption('search');
            $found = $this->inspector->searchGroups(\is_string($search) ? $search : '', 100);
            $output->writeln(\sprintf('Directory groups (%d%s):', \count($found), 100 === \count($found) ? ', first 100' : ''));
            foreach ($found as $group) {
                $output->writeln(\sprintf('  %s  <comment>%s</comment>', OutputFormatter::escape($group->name), OutputFormatter::escape($group->dn)));
            }

            return Command::SUCCESS;
        } catch (DirectoryUnavailable $e) {
            $output->writeln('<error>'.OutputFormatter::escape($e->getMessage()).'</error>');

            return Command::FAILURE;
        }
    }
}
