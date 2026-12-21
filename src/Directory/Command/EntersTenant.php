<?php

declare(strict_types=1);

namespace Keystead\Directory\Command;

use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\InvalidTenantPrefix;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tenancy\Domain\TenantPrefix;
use Keystead\Tenancy\TenantRepository;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * Resolves the "prefix" argument and enters that tenant's context.
 */
trait EntersTenant
{
    private function enterTenant(InputInterface $input, OutputInterface $output, TenantRepository $tenants, TenantContext $context): ?Tenant
    {
        $value = $input->getArgument('prefix');
        try {
            $prefix = TenantPrefix::fromString(\is_string($value) ? $value : '');
        } catch (InvalidTenantPrefix $e) {
            $output->writeln('<error>'.$e->getMessage().'</error>');

            return null;
        }
        $tenant = $tenants->findByPrefix($prefix);
        if (null === $tenant) {
            $output->writeln(\sprintf('<error>No tenant with prefix %s.</error>', $prefix));

            return null;
        }
        $context->enter($tenant->id());

        return $tenant;
    }
}
