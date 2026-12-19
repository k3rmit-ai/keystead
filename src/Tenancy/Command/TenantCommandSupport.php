<?php

declare(strict_types=1);

namespace Keystead\Tenancy\Command;

use Keystead\Tenancy\Domain\InvalidTenantPrefix;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tenancy\Domain\TenantPrefix;
use Keystead\Tenancy\TenantRepository;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * @internal shared lookup for the tenant commands
 */
final class TenantCommandSupport
{
    /**
     * Finds the tenant named by the "prefix" argument or reports why not.
     */
    public static function tenantFromArgument(InputInterface $input, OutputInterface $output, TenantRepository $tenants): ?Tenant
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
        }

        return $tenant;
    }
}
