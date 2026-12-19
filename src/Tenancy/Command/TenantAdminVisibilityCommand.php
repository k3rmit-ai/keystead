<?php

declare(strict_types=1);

namespace Keystead\Tenancy\Command;

use Keystead\Tenancy\Domain\AdminVisibility;
use Keystead\Tenancy\TenantLifecycle;
use Keystead\Tenancy\TenantRepository;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Helper\QuestionHelper;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Question\ConfirmationQuestion;

#[AsCommand(name: 'keystead:tenant:admin-visibility', description: 'Change whether a tenant\'s administrators may read all of its secrets')]
final class TenantAdminVisibilityCommand extends Command
{
    public function __construct(
        private readonly TenantRepository $tenants,
        private readonly TenantLifecycle $lifecycle,
    ) {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this
            ->addArgument('prefix', InputArgument::REQUIRED, 'Login prefix of the tenant')
            ->addArgument('visibility', InputArgument::REQUIRED, 'allow or deny')
            ->addOption('yes', null, InputOption::VALUE_NONE, 'Confirm "allow" without asking')
            ->setHelp(<<<'HELP'
                Only possible here on the server, never in the web interface, so a taken-over
                administrator account cannot give itself access to all secrets (ADR 0009).
                The change is recorded in the platform's and the tenant's audit log.
                HELP);
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $value = $input->getArgument('visibility');
        $visibility = \is_string($value) ? AdminVisibility::tryFrom($value) : null;
        if (null === $visibility) {
            $output->writeln('<error>The visibility must be "allow" or "deny".</error>');

            return Command::INVALID;
        }
        $tenant = TenantCommandSupport::tenantFromArgument($input, $output, $this->tenants);
        if (null === $tenant) {
            return Command::FAILURE;
        }
        if (AdminVisibility::Allow === $visibility && AdminVisibility::Allow !== $tenant->adminVisibility() && true !== $input->getOption('yes')) {
            $helper = $this->getHelper('question');
            \assert($helper instanceof QuestionHelper);
            $confirmed = $input->isInteractive() && true === $helper->ask($input, $output, new ConfirmationQuestion(
                \sprintf('Give the administrators of %s read access to every secret of the tenant? [y/N] ', $tenant->prefix()),
                false,
            ));
            if (!$confirmed) {
                $output->writeln('<error>Not changed. Confirm interactively or pass --yes.</error>');

                return Command::FAILURE;
            }
        }

        $changed = $this->lifecycle->changeAdminVisibility($tenant, $visibility);
        $output->writeln($changed
            ? \sprintf('Admin visibility of %s is now "%s".', $tenant->prefix(), $visibility->value)
            : \sprintf('Admin visibility of %s already is "%s".', $tenant->prefix(), $visibility->value));

        return Command::SUCCESS;
    }
}
