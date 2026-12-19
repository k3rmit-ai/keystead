<?php

declare(strict_types=1);

namespace Keystead\Audit\Command;

use Keystead\Audit\AuditChainVerifier;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tenancy\TenantRepository;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Helper\Table;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;

#[AsCommand(name: 'keystead:audit:verify', description: 'Verify the audit hash chains of the platform and all tenants')]
final class AuditVerifyCommand extends Command
{
    public function __construct(
        private readonly AuditChainVerifier $verifier,
        private readonly TenantRepository $tenants,
    ) {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this->setHelp(<<<'HELP'
            Recomputes every chain and prints its head hash. Keep the head hashes
            somewhere else (ticket, mail, SIEM): a matching head hash later proves
            that nothing before it was changed, even by someone with database access.
            HELP);
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $results = [['platform', $this->verifier->verifyPlatform()]];
        foreach ($this->tenants->all() as $tenant) {
            $results[] = [self::label($tenant), $this->verifier->verifyTenant($tenant->id()->value)];
        }

        $table = new Table($output);
        $table->setHeaders(['Chain', 'Events', 'Head hash', 'Result']);
        $broken = 0;
        foreach ($results as [$label, $result]) {
            if (!$result->intact()) {
                ++$broken;
            }
            $table->addRow([$label, $result->events, $result->headHash, $result->intact() ? 'intact' : '<error>'.$result->problem.'</error>']);
        }
        $table->render();

        return 0 === $broken ? Command::SUCCESS : Command::FAILURE;
    }

    private static function label(Tenant $tenant): string
    {
        return 'tenant '.$tenant->prefix()->value;
    }
}
