<?php

declare(strict_types=1);

namespace Keystead\Directory\Command;

use Keystead\Audit\Actor;
use Keystead\Directory\Domain\EntraCloud;
use Keystead\Directory\Domain\EntraConnection;
use Keystead\Directory\Entra\EntraConnections;
use Keystead\Identity\Command\PasswordPrompt;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\TenantRepository;
use Psr\Clock\ClockInterface;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Helper\QuestionHelper;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

#[AsCommand(name: 'keystead:entra:configure', description: 'Set up or change a tenant\'s Microsoft Entra ID sign-in (beta)')]
final class EntraConfigureCommand extends Command
{
    use EntersTenant;

    public function __construct(
        private readonly TenantRepository $tenants,
        private readonly TenantContext $context,
        private readonly EntraConnections $connections,
        private readonly ClockInterface $clock,
    ) {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this
            ->addArgument('prefix', InputArgument::REQUIRED, 'Login prefix of the tenant')
            ->addOption('entra-tenant', null, InputOption::VALUE_REQUIRED, 'Directory (tenant) id of the organisation\'s Entra ID, a GUID')
            ->addOption('client-id', null, InputOption::VALUE_REQUIRED, 'Application (client) id of the app registration, a GUID')
            ->addOption('cloud', null, InputOption::VALUE_REQUIRED, 'global (default), us_government or china')
            ->addOption('certificate', null, InputOption::VALUE_REQUIRED, 'PEM file with the certificate uploaded to the app registration')
            ->addOption('private-key', null, InputOption::VALUE_REQUIRED, 'PEM file with its private key (RSA, unencrypted); read once, stored encrypted')
            ->addOption('client-secret', null, InputOption::VALUE_NONE, 'Use a client secret instead (asked, or from standard input with --secret-stdin)')
            ->addOption('secret-stdin', null, InputOption::VALUE_NONE, 'Read the client secret from the first line of standard input')
            ->addOption('secret-expires', null, InputOption::VALUE_REQUIRED, 'When the client secret expires (YYYY-MM-DD), for the warning')
            ->addOption('max-departures', null, InputOption::VALUE_REQUIRED, 'Synchronisation stops when more than this percentage of accounts would lose access at once (1 to 100)')
            ->setHelp(<<<'HELP'
                The app registration lives in the organisation's own Entra ID, for that
                organisation only. Redirect URI (Web): https://<your keystead>/login/entra/callback.
                Graph application permissions: User.Read.All, GroupMember.Read.All (admin consent).
                A certificate is preferred over a client secret. See docs/ops/entra.md.

                  keystead:entra:configure ACME --entra-tenant=<GUID> --client-id=<GUID> \
                    --certificate=/etc/keystead/acme-entra.crt --private-key=/etc/keystead/acme-entra.key

                Then test with keystead:entra:test and switch the tenant with
                keystead:tenant:sign-in ACME --source=entra.
                HELP);
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        if (null === ($tenant = $this->enterTenant($input, $output, $this->tenants, $this->context))) {
            return Command::FAILURE;
        }
        $now = $this->clock->now();
        $connection = $this->connections->current();
        $secret = null;
        try {
            $cloudOption = self::option($input, 'cloud');
            $cloud = null === $cloudOption ? null : (EntraCloud::tryFrom($cloudOption) ?? throw new \InvalidArgumentException('--cloud must be global, us_government or china.'));
            $entraTenant = self::option($input, 'entra-tenant');
            $clientId = self::option($input, 'client-id');
            if (null === $connection) {
                if (null === $entraTenant || null === $clientId) {
                    throw new \InvalidArgumentException('A new connection needs --entra-tenant and --client-id.');
                }
                $connection = new EntraConnection($tenant->id(), $entraTenant, $clientId, $cloud ?? EntraCloud::Global, $now);
            } elseif (null !== $entraTenant || null !== $clientId || null !== $cloud) {
                $connection->changeApp($entraTenant ?? $connection->entraTenantId(), $clientId ?? $connection->clientId(), $cloud ?? $connection->cloud(), $now);
            }

            $certificate = self::option($input, 'certificate');
            $keyFile = self::option($input, 'private-key');
            $credentialChanged = false;
            if (null !== $certificate || null !== $keyFile) {
                if (null === $certificate || null === $keyFile) {
                    throw new \InvalidArgumentException('Give --certificate and --private-key together.');
                }
                $key = self::readFile($keyFile);
                try {
                    $this->connections->useCertificate($connection, self::readFile($certificate), $key);
                } finally {
                    sodium_memzero($key);
                }
                $credentialChanged = true;
            } elseif (true === $input->getOption('client-secret') || true === $input->getOption('secret-stdin')) {
                $helper = $this->getHelper('question');
                \assert($helper instanceof QuestionHelper);
                $secret = PasswordPrompt::ask($helper, $input, $output, 'Client secret', true === $input->getOption('secret-stdin'));
                if (null === $secret) {
                    return Command::INVALID;
                }
                $expires = self::option($input, 'secret-expires');
                $expiresAt = null === $expires ? null : \DateTimeImmutable::createFromFormat('!Y-m-d', $expires, new \DateTimeZone('UTC'));
                if (false === $expiresAt) {
                    throw new \InvalidArgumentException('--secret-expires is a date such as 2027-06-30.');
                }
                $this->connections->useSecret($connection, $secret, $expiresAt);
                $credentialChanged = true;
            }
            $departures = self::option($input, 'max-departures');
            if (null !== $departures) {
                $connection->changeDepartureLimit(1 === preg_match('/^\d{1,3}$/', $departures) ? (int) $departures : 0, $now);
            }
            $this->connections->save($connection, Actor::cli(), $credentialChanged);
        } catch (\InvalidArgumentException $e) {
            $output->writeln('<error>'.$e->getMessage().'</error>');

            return Command::INVALID;
        } finally {
            if (null !== $secret) {
                sodium_memzero($secret);
            }
        }

        $output->writeln(\sprintf('Entra ID connection of %s saved (%s).', $tenant->prefix()->value, $connection->credentialType()->value));
        if (null !== $connection->credentialExpiresAt()) {
            $output->writeln(\sprintf('The %s expires on %s.', $connection->credentialType()->value, $connection->credentialExpiresAt()->format('Y-m-d')));
        }
        $output->writeln(\sprintf('Test it with keystead:entra:test %s.', $tenant->prefix()->value));

        return Command::SUCCESS;
    }

    private static function option(InputInterface $input, string $name): ?string
    {
        $value = $input->getOption($name);

        return \is_string($value) && '' !== $value ? $value : null;
    }

    private static function readFile(string $path): string
    {
        if (!is_file($path) || !is_readable($path) || filesize($path) > EntraConnection::MAX_PEM_LENGTH) {
            throw new \InvalidArgumentException(\sprintf('%s cannot be read (or is larger than 64 KiB).', basename($path)));
        }

        return (string) file_get_contents($path);
    }
}
