<?php

declare(strict_types=1);

namespace Keystead\Identity\Command;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Identity\Account\Account;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Group\Group;
use Keystead\Identity\Group\GroupExists;
use Keystead\Identity\Group\GroupInUse;
use Keystead\Identity\Group\Groups;
use Keystead\Identity\Group\GroupSource;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\InvalidTenantPrefix;
use Keystead\Tenancy\Domain\TenantPrefix;
use Keystead\Tenancy\TenantRepository;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Formatter\OutputFormatter;
use Symfony\Component\Console\Helper\Table;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

#[AsCommand(name: 'keystead:group', description: 'Manage a tenant\'s local groups: list, create, delete, members, add, remove')]
final class GroupCommand extends Command
{
    private const array ACTIONS = ['list', 'create', 'delete', 'members', 'add', 'remove'];

    public function __construct(
        private readonly TenantRepository $tenants,
        private readonly TenantContext $context,
        private readonly Groups $groups,
        private readonly EntityManagerInterface $entityManager,
    ) {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this
            ->addArgument('action', InputArgument::REQUIRED, implode('|', self::ACTIONS))
            ->addArgument('prefix', InputArgument::REQUIRED, 'Login prefix of the tenant')
            ->addArgument('group', InputArgument::OPTIONAL, 'Group name')
            ->addArgument('users', InputArgument::IS_ARRAY | InputArgument::OPTIONAL, 'User names (for add and remove)')
            ->addOption('description', null, InputOption::VALUE_REQUIRED, 'Description (for create)', '')
            ->addOption('confirm', null, InputOption::VALUE_REQUIRED, 'Repeat the group name (for delete)')
            ->setHelp(<<<'HELP'
                <info>keystead:group list ACME</info>
                <info>keystead:group create ACME "IT Operations" --description="Servers and network"</info>
                <info>keystead:group add ACME "IT Operations" jdoe asmith</info>
                <info>keystead:group remove ACME "IT Operations" jdoe</info>
                <info>keystead:group members ACME "IT Operations"</info>
                <info>keystead:group delete ACME "IT Operations" --confirm="IT Operations"</info>
                HELP);
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $action = self::text($input->getArgument('action'));
        if (!\in_array($action, self::ACTIONS, true)) {
            $output->writeln('<error>Action must be one of: '.implode(', ', self::ACTIONS).'.</error>');

            return Command::INVALID;
        }
        try {
            $tenant = $this->tenants->findByPrefix(TenantPrefix::fromString(self::text($input->getArgument('prefix'))));
        } catch (InvalidTenantPrefix $e) {
            $output->writeln('<error>'.$e->getMessage().'</error>');

            return Command::INVALID;
        }
        if (null === $tenant) {
            $output->writeln('<error>No tenant with that prefix.</error>');

            return Command::FAILURE;
        }
        $this->context->enter($tenant->id());

        if ('list' === $action) {
            return $this->list($output);
        }
        $name = self::text($input->getArgument('group'));
        if ('' === $name) {
            $output->writeln('<error>Name the group.</error>');

            return Command::INVALID;
        }
        if ('create' === $action) {
            try {
                $group = $this->groups->create($name, self::text($input->getOption('description')));
            } catch (GroupExists $e) {
                $output->writeln('<error>'.$e->getMessage().'</error>');

                return Command::FAILURE;
            } catch (\InvalidArgumentException $e) {
                $output->writeln('<error>'.$e->getMessage().'</error>');

                return Command::INVALID;
            }
            $output->writeln(\sprintf('Created group %s.', OutputFormatter::escape($group->name())));

            return Command::SUCCESS;
        }

        $group = $this->groups->find($name);
        if (null === $group) {
            $output->writeln('<error>No such group.</error>');

            return Command::FAILURE;
        }
        $label = OutputFormatter::escape($group->name());
        if ('members' !== $action && GroupSource::Local !== $group->source()) {
            $output->writeln('<error>Directory groups are changed in the directory, not in Keystead.</error>');

            return Command::FAILURE;
        }

        switch ($action) {
            case 'members':
                foreach ($this->groups->members($group) as $user) {
                    $output->writeln(OutputFormatter::escape($tenant->prefix()->value.'\\'.$user->username()));
                }

                return Command::SUCCESS;
            case 'delete':
                if (Account::canonical(self::text($input->getOption('confirm'))) !== Account::canonical($group->name())) {
                    $output->writeln('<error>Repeat the group name with --confirm.</error>');

                    return Command::INVALID;
                }
                try {
                    $this->groups->delete($group);
                } catch (GroupInUse $e) {
                    $output->writeln('<error>'.$e->getMessage().' Give the items and folders other readers and managers first.</error>');

                    return Command::FAILURE;
                }
                $output->writeln(\sprintf('Deleted group %s.', $label));

                return Command::SUCCESS;
            default:
                return $this->changeMembers($input, $output, $action, $group);
        }
    }

    private function changeMembers(InputInterface $input, OutputInterface $output, string $action, Group $group): int
    {
        $names = $input->getArgument('users');
        $names = \is_array($names) ? array_values(array_filter($names, \is_string(...))) : [];
        if ([] === $names) {
            $output->writeln('<error>Name at least one user.</error>');

            return Command::INVALID;
        }
        $failed = 0;
        foreach ($names as $username) {
            $user = $this->entityManager->getRepository(TenantUser::class)->findOneBy(['usernameCanonical' => Account::canonical($username)]);
            if (null === $user) {
                $output->writeln(\sprintf('<error>No user %s.</error>', OutputFormatter::escape($username)));
                ++$failed;
                continue;
            }
            $changed = 'add' === $action ? $this->groups->addMember($group, $user) : $this->groups->removeMember($group, $user);
            $output->writeln(\sprintf(
                '%s: %s',
                OutputFormatter::escape($user->username()),
                $changed ? ('add' === $action ? 'added' : 'removed') : ('add' === $action ? 'already a member' : 'not a member'),
            ));
        }

        return 0 === $failed ? Command::SUCCESS : Command::FAILURE;
    }

    private function list(OutputInterface $output): int
    {
        $groups = $this->groups->all();
        if ([] === $groups) {
            $output->writeln('No groups.');

            return Command::SUCCESS;
        }
        $table = new Table($output);
        $table->setHeaders(['Group', 'Source', 'Members', 'Description']);
        foreach ($groups as $group) {
            $table->addRow([OutputFormatter::escape($group->name()), $group->source()->value, \count($this->groups->members($group)), OutputFormatter::escape($group->description())]);
        }
        $table->render();

        return Command::SUCCESS;
    }

    private static function text(mixed $value): string
    {
        return \is_string($value) ? $value : '';
    }
}
