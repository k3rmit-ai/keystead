<?php

declare(strict_types=1);

namespace Keystead\Identity\Command;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Audit\Actor;
use Keystead\Audit\AuditTrail;
use Keystead\Identity\Account\AccountDirectory;
use Keystead\Identity\Account\TenantUser;
use Keystead\Tenancy\Login\InvalidLoginName;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

#[AsCommand(name: 'keystead:account:recover', description: 'Unlock an account and/or remove its second factor (lost authenticator)')]
final class AccountRecoveryCommand extends Command
{
    public function __construct(
        private readonly EntityManagerInterface $entityManager,
        private readonly AccountDirectory $directory,
        private readonly AuditTrail $trail,
    ) {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this
            ->addArgument('login', InputArgument::REQUIRED, 'DOMAIN\user, or the administrator name with --platform')
            ->addOption('platform', null, InputOption::VALUE_NONE, 'The account is a platform administrator')
            ->addOption('unlock', null, InputOption::VALUE_NONE, 'Clear failed sign-ins and the lock')
            ->addOption('reset-second-factor', null, InputOption::VALUE_NONE, 'Remove TOTP and recovery codes; the account sets them up again at the next sign-in')
            ->setHelp('Verify the person\'s identity out of band before resetting a second factor. Every action is audited.');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $unlock = true === $input->getOption('unlock');
        $reset = true === $input->getOption('reset-second-factor');
        if (!$unlock && !$reset) {
            $output->writeln('<error>Choose --unlock and/or --reset-second-factor.</error>');

            return Command::INVALID;
        }
        $platform = true === $input->getOption('platform');
        try {
            $login = $input->getArgument('login');
            [, $account] = $this->directory->find(\is_string($login) ? $login : '', $platform);
        } catch (InvalidLoginName) {
            $output->writeln('<error>Give the account as DOMAIN\user (or use --platform).</error>');

            return Command::INVALID;
        }
        if (null === $account) {
            $output->writeln('<error>No such account.</error>');

            return Command::FAILURE;
        }

        $setupCode = null;
        $this->entityManager->wrapInTransaction(function () use ($account, $unlock, $reset, $platform, &$setupCode): void {
            $actions = [];
            if ($unlock) {
                $account->unlock();
                $actions[] = 'unlocked';
            }
            if ($reset) {
                $account->disableSecondFactor();
                if ($platform || ($account instanceof TenantUser && $account->role()->requiresSecondFactor())) {
                    $setupCode = $account->issueSetupCode(new \DateTimeImmutable());
                }
                $actions[] = 'second_factor.reset';
            }
            $this->entityManager->flush();
            foreach ($actions as $action) {
                if ($platform) {
                    $this->trail->recordPlatformEvent('platform_admin.'.$action, Actor::cli(), ['username' => $account->username()], 'platform_admin', $account->id());
                } else {
                    $this->trail->recordTenantEvent('account.'.$action, Actor::cli(), ['username' => $account->username()], 'user', $account->id());
                }
            }
        });

        $output->writeln(\sprintf('Done: %s.', implode(', ', array_filter([$unlock ? 'unlocked' : null, $reset ? 'second factor removed, sessions ended' : null]))));
        if (\is_string($setupCode)) {
            $output->writeln(\sprintf('New setup code (valid 24 hours): %s', $setupCode));
        }

        return Command::SUCCESS;
    }
}
