<?php

declare(strict_types=1);

namespace Keystead\Tenancy\Command;

use Keystead\Crypto\RootKey\RootKeyProvider;
use Keystead\Crypto\RootKey\RootKeyUnavailable;
use Keystead\Tenancy\Key\RootKeyRewrap;
use Psr\Log\LoggerInterface;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;

#[AsCommand(name: 'keystead:key:rewrap', description: 'Re-wrap all tenant keys with the primary root key')]
final class KeyRewrapCommand extends Command
{
    public function __construct(
        private readonly RootKeyProvider $rootKeys,
        private readonly RootKeyRewrap $rewrap,
        private readonly LoggerInterface $logger,
    ) {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this->setHelp(<<<'HELP'
            Step 2 of a root key rotation (docs/ops/keys.md):

              1. Put the new root key line in front of the old one in the root key file.
              2. Run this command.
              3. Check with keystead:key:status, then remove the old line.
            HELP);
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        try {
            $primary = $this->rootKeys->ring()->primary()->id;
            $count = $this->rewrap->run();
        } catch (RootKeyUnavailable $e) {
            $output->writeln('<error>'.$e->getMessage().'</error>');

            return Command::FAILURE;
        }

        $this->logger->notice('Tenant keys re-wrapped', ['root_key' => $primary, 'count' => $count]);
        $output->writeln(\sprintf('Re-wrapped %d tenant key(s) with root key %s.', $count, $primary));

        return Command::SUCCESS;
    }
}
