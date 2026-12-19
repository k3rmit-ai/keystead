<?php

declare(strict_types=1);

namespace Keystead\Tenancy\Command;

use Keystead\Crypto\RootKey\RootKeyProvider;
use Keystead\Crypto\RootKey\RootKeyRing;
use Keystead\Crypto\RootKey\RootKeyUnavailable;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Key\TenantKey;
use Keystead\Tenancy\Key\TenantKeys;
use Keystead\Tenancy\Key\TenantKeyState;
use Keystead\Tenancy\TenantRepository;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Helper\Table;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;

#[AsCommand(name: 'keystead:key:status', description: 'Show the root keys and every tenant\'s key versions')]
final class KeyStatusCommand extends Command
{
    public function __construct(
        private readonly RootKeyProvider $rootKeys,
        private readonly TenantRepository $tenants,
        private readonly TenantContext $context,
        private readonly TenantKeys $keys,
    ) {
        parent::__construct();
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $problems = 0;
        $ring = null;
        try {
            $ring = $this->rootKeys->ring();
            $output->writeln(\sprintf('Root key file %s: %d key(s), primary %s', $this->rootKeys->path(), \count($ring->ids()), $ring->primary()->id));
            foreach (\array_slice($ring->ids(), 1) as $id) {
                $output->writeln('  also loaded: '.$id);
            }
        } catch (RootKeyUnavailable $e) {
            $output->writeln('<error>'.$e->getMessage().'</error>');
            ++$problems;
        }

        $tenants = $this->tenants->all();
        if ([] === $tenants) {
            $output->writeln('No tenants.');

            return 0 === $problems ? Command::SUCCESS : Command::FAILURE;
        }

        $table = new Table($output);
        $table->setHeaders(['Tenant', 'Active version', 'Retiring versions', 'Wrapped with root key']);
        foreach ($tenants as $tenant) {
            /** @var list<TenantKey> $keys */
            $keys = $this->context->runAs($tenant->id(), fn (): array => $this->keys->all());
            $active = array_values(array_filter($keys, static fn (TenantKey $k): bool => TenantKeyState::Active === $k->state()));
            $retiring = array_values(array_filter($keys, static fn (TenantKey $k): bool => TenantKeyState::Retiring === $k->state()));
            $roots = array_values(array_unique(array_map(fn (TenantKey $k): string => $this->describeRoot($k->rootKeyId(), $ring), $keys)));
            if (1 !== \count($active)) {
                ++$problems;
            }
            foreach ($keys as $key) {
                if (null === $ring?->find($key->rootKeyId())) {
                    ++$problems;
                }
            }
            $table->addRow([
                $tenant->prefix()->value,
                1 === \count($active) ? (string) $active[0]->version() : '<error>none</error>',
                [] === $retiring ? '-' : implode(', ', array_map(static fn (TenantKey $k): string => (string) $k->version(), $retiring)),
                implode(', ', $roots),
            ]);
        }
        $table->render();

        if ($problems > 0) {
            $output->writeln('<error>Problems found; see docs/ops/keys.md.</error>');

            return Command::FAILURE;
        }

        return Command::SUCCESS;
    }

    private function describeRoot(string $id, ?RootKeyRing $ring): string
    {
        if (null === $ring || null === $ring->find($id)) {
            return $id.' (missing)';
        }

        return $ring->primary()->id === $id ? $id : $id.' (older)';
    }
}
