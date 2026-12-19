<?php

declare(strict_types=1);

namespace Keystead\Audit\Command;

use Keystead\Audit\AuditChainVerifier;
use Keystead\Audit\AuditTrail;
use Keystead\Audit\ChainVerification;
use Keystead\Tenancy\Domain\InvalidTenantPrefix;
use Keystead\Tenancy\Domain\TenantPrefix;
use Keystead\Tenancy\TenantRepository;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Helper\Table;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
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
        $this
            ->addOption('expect', null, InputOption::VALUE_REQUIRED | InputOption::VALUE_IS_ARRAY, 'An anchor noted earlier: CHAIN=SEQUENCE:HASH (CHAIN is "platform" or a tenant prefix)')
            ->setHelp(<<<'HELP'
                Recomputes every chain and prints, per chain, the last event number and its
                hash. Note these anchors outside the server from time to time (ticket, mail,
                SIEM), for example <info>platform=42:3f9a…</info>. Later, pass them back:

                  <info>keystead:audit:verify --expect=platform=42:3f9a… --expect=ACME=17:b2c4…</info>

                The command fails if the event at that number no longer has that hash, which
                reveals a chain rewritten by someone with database access.
                HELP);
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $chains = ['platform' => AuditTrail::PLATFORM_CHAIN];
        foreach ($this->tenants->all() as $tenant) {
            $chains[$tenant->prefix()->value] = $tenant->id()->value;
        }

        $table = new Table($output);
        $table->setHeaders(['Chain', 'Last event', 'Hash of last event', 'Result']);
        $failures = 0;
        foreach ($chains as $label => $chain) {
            try {
                $result = AuditTrail::PLATFORM_CHAIN === $chain ? $this->verifier->verifyPlatform() : $this->verifier->verifyTenant($chain);
            } catch (\Throwable $e) {
                $result = new ChainVerification($chain, 0, '', 'Verification failed: '.$e->getMessage());
            }
            $failures += $result->intact() ? 0 : 1;
            $table->addRow([$label, $result->events, $result->headHash, $result->intact() ? 'intact' : '<error>'.$result->problem.'</error>']);
        }
        $table->render();

        foreach ((array) $input->getOption('expect') as $anchor) {
            if (!\is_string($anchor) || 1 !== preg_match('/^([^=]+)=(\d+):([0-9a-f]{64})$/D', $anchor, $m)) {
                $output->writeln(\sprintf('<error>Invalid anchor "%s"; use CHAIN=SEQUENCE:HASH.</error>', \is_string($anchor) ? $anchor : ''));

                return Command::INVALID;
            }
            $label = 'platform' === $m[1] ? 'platform' : self::prefix($m[1]);
            $chain = null === $label ? null : ($chains[$label] ?? null);
            if (null === $chain) {
                $output->writeln(\sprintf('<error>Anchor %s: unknown chain.</error>', $m[1]));
                ++$failures;
                continue;
            }
            $stored = $this->verifier->storedHash($chain, (int) $m[2]);
            if (null === $stored || !hash_equals($m[3], $stored)) {
                $output->writeln(\sprintf('<error>Anchor %s=%s does not match: the chain was rewritten or events were removed.</error>', $label, $m[2]));
                ++$failures;
            } else {
                $output->writeln(\sprintf('Anchor %s=%s matches.', $label, $m[2]));
            }
        }

        return 0 === $failures ? Command::SUCCESS : Command::FAILURE;
    }

    private static function prefix(string $value): ?string
    {
        try {
            return TenantPrefix::fromString($value)->value;
        } catch (InvalidTenantPrefix) {
            return null;
        }
    }
}
