<?php

declare(strict_types=1);

namespace Keystead\Tenancy\Command;

use Keystead\Tenancy\TenantRepository;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Formatter\OutputFormatter;
use Symfony\Component\Console\Helper\Table;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;

#[AsCommand(name: 'keystead:tenant:list', description: 'List all tenants')]
final class TenantListCommand extends Command
{
    public function __construct(private readonly TenantRepository $tenants)
    {
        parent::__construct();
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $tenants = $this->tenants->all();
        if ([] === $tenants) {
            $output->writeln('No tenants.');

            return Command::SUCCESS;
        }

        $table = new Table($output);
        $table->setHeaders(['Prefix', 'Name', 'Status', 'Admin visibility', 'Sign-in', 'Created (UTC)', 'Id']);
        foreach ($tenants as $tenant) {
            $table->addRow([
                $tenant->prefix()->value,
                OutputFormatter::escape($tenant->name()),
                $tenant->status()->value,
                $tenant->adminVisibility()->value,
                $tenant->signInPolicy()->source->value,
                $tenant->createdAt()->setTimezone(new \DateTimeZone('UTC'))->format('Y-m-d H:i'),
                $tenant->id()->value,
            ]);
        }
        $table->render();

        return Command::SUCCESS;
    }
}
