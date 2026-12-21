<?php

declare(strict_types=1);

namespace Keystead\Directory\Command;

use Keystead\Audit\Actor;
use Keystead\Directory\DirectoryConnections;
use Keystead\Directory\Domain\DirectoryConnection;
use Keystead\Directory\Domain\MembershipLookup;
use Keystead\Directory\Domain\TransportSecurity;
use Keystead\Identity\Command\PasswordPrompt;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\AuthSource;
use Keystead\Tenancy\Domain\InvalidTenantPrefix;
use Keystead\Tenancy\Domain\TenantPrefix;
use Keystead\Tenancy\TenantRepository;
use Psr\Clock\ClockInterface;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Helper\QuestionHelper;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

#[AsCommand(name: 'keystead:directory:configure', description: 'Set up or change a tenant\'s Active Directory or LDAP connection')]
final class DirectoryConfigureCommand extends Command
{
    public function __construct(
        private readonly TenantRepository $tenants,
        private readonly TenantContext $context,
        private readonly DirectoryConnections $connections,
        private readonly ClockInterface $clock,
    ) {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this
            ->addArgument('prefix', InputArgument::REQUIRED, 'Login prefix of the tenant')
            ->addOption('type', null, InputOption::VALUE_REQUIRED, 'active_directory or ldap (new connections)')
            ->addOption('host', null, InputOption::VALUE_REQUIRED | InputOption::VALUE_IS_ARRAY, 'Server as host or host:port; repeat for failover, tried in order')
            ->addOption('transport', null, InputOption::VALUE_REQUIRED, 'ldaps (port 636) or starttls (port 389)')
            ->addOption('ca-file', null, InputOption::VALUE_REQUIRED, 'PEM file with the CA certificate(s) of the servers; "system" for the system\'s CAs')
            ->addOption('bind-dn', null, InputOption::VALUE_REQUIRED, 'Service account: a DN, or user@domain for Active Directory')
            ->addOption('base-dn', null, InputOption::VALUE_REQUIRED, 'Where users are searched, e.g. DC=acme,DC=local')
            ->addOption('user-filter', null, InputOption::VALUE_REQUIRED, 'LDAP filter for users')
            ->addOption('login-attribute', null, InputOption::VALUE_REQUIRED, 'Attribute with the sign-in name')
            ->addOption('display-name-attribute', null, InputOption::VALUE_REQUIRED, 'Attribute with the display name')
            ->addOption('email-attribute', null, InputOption::VALUE_REQUIRED, 'Attribute with the e-mail address')
            ->addOption('id-attribute', null, InputOption::VALUE_REQUIRED, 'Attribute with a stable unique id (objectGUID, entryUUID, nsUniqueId, ipaUniqueID)')
            ->addOption('group-base-dn', null, InputOption::VALUE_REQUIRED, 'Where groups are searched ("" for the base DN)')
            ->addOption('group-filter', null, InputOption::VALUE_REQUIRED, 'LDAP filter for groups')
            ->addOption('group-name-attribute', null, InputOption::VALUE_REQUIRED, 'Attribute with the group name (cn)')
            ->addOption('membership', null, InputOption::VALUE_REQUIRED, 'How group members are found: ad_nested (Active Directory), member (member DNs, nested) or member_uid (posixGroup)')
            ->addOption('member-attribute', null, InputOption::VALUE_REQUIRED, 'Group attribute with the members: member, uniqueMember or memberUid')
            ->addOption('max-departures', null, InputOption::VALUE_REQUIRED, 'Synchronisation stops when more than this percentage of directory accounts would lose access at once (1 to 100)')
            ->addOption('timeout', null, InputOption::VALUE_REQUIRED, 'Seconds per server (1 to 60)')
            ->addOption('bind-password', null, InputOption::VALUE_NONE, 'Ask for a new service account password (asked for new connections anyway)')
            ->addOption('password-stdin', null, InputOption::VALUE_NONE, 'Read the service account password from the first line of standard input')
            ->setHelp(<<<'HELP'
                Connections are always encrypted (LDAPS or StartTLS) and the server certificate
                is verified. The service account needs read access only; its password is
                stored encrypted with the tenant key and never accepted as an argument.

                Example (Active Directory with two domain controllers and an internal CA):

                  keystead:directory:configure ACME --type=active_directory \
                    --host=dc1.acme.local --host=dc2.acme.local --transport=ldaps \
                    --ca-file=/etc/keystead/acme-ca.pem --bind-dn=svc-keystead@acme.local \
                    --base-dn=DC=acme,DC=local

                Then test with keystead:directory:test and switch the tenant with
                keystead:tenant:sign-in ACME --source=active_directory.
                HELP);
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $value = $input->getArgument('prefix');
        try {
            $prefix = TenantPrefix::fromString(\is_string($value) ? $value : '');
        } catch (InvalidTenantPrefix $e) {
            $output->writeln('<error>'.$e->getMessage().'</error>');

            return Command::INVALID;
        }
        $tenant = $this->tenants->findByPrefix($prefix);
        if (null === $tenant) {
            $output->writeln(\sprintf('<error>No tenant with prefix %s.</error>', $prefix));

            return Command::FAILURE;
        }
        $this->context->enter($tenant->id());
        $connection = $this->connections->current();
        $now = $this->clock->now();

        try {
            $caFile = self::option($input, 'ca-file');
            $ca = null === $caFile ? false : ('system' === $caFile ? null : self::readFile($caFile));
            $transport = self::option($input, 'transport');
            $transport = null === $transport ? null : (TransportSecurity::tryFrom($transport) ?? throw new \InvalidArgumentException('--transport must be ldaps or starttls.'));
            /** @var list<string> $hosts */
            $hosts = array_values(array_filter((array) $input->getOption('host'), \is_string(...)));

            if (null === $connection) {
                $type = AuthSource::tryFrom(self::option($input, 'type') ?? '');
                $bindDn = self::option($input, 'bind-dn');
                $baseDn = self::option($input, 'base-dn');
                if (null === $type || [] === $hosts || null === $transport || null === $bindDn || null === $baseDn) {
                    throw new \InvalidArgumentException('A new connection needs --type, --host, --transport, --bind-dn and --base-dn.');
                }
                $connection = new DirectoryConnection($tenant->id(), $type, $hosts, $transport, false === $ca ? null : $ca, $bindDn, $baseDn, $now);
            } else {
                if (null !== self::option($input, 'type') && self::option($input, 'type') !== $connection->type()->value) {
                    throw new \InvalidArgumentException('The type of an existing connection cannot change.');
                }
                if ([] !== $hosts || null !== $transport || false !== $ca) {
                    $connection->changeServer([] !== $hosts ? $hosts : $connection->hosts(), $transport ?? $connection->transport(), false === $ca ? $connection->caCertificates() : $ca, $now);
                }
                if (null !== self::option($input, 'bind-dn') || null !== self::option($input, 'base-dn')) {
                    $connection->changeDirectoryNames(self::option($input, 'bind-dn') ?? $connection->bindDn(), self::option($input, 'base-dn') ?? $connection->baseDn(), $now);
                }
            }
            $connection->changeUserSearch(
                self::option($input, 'user-filter') ?? $connection->userFilter(),
                self::option($input, 'login-attribute') ?? $connection->loginAttribute(),
                self::option($input, 'display-name-attribute') ?? $connection->displayNameAttribute(),
                self::option($input, 'email-attribute') ?? $connection->emailAttribute(),
                self::option($input, 'id-attribute') ?? $connection->idAttribute(),
                $now,
            );
            $lookup = self::option($input, 'membership');
            $lookup = null === $lookup ? null : (MembershipLookup::tryFrom($lookup) ?? throw new \InvalidArgumentException('--membership must be ad_nested, member or member_uid.'));
            $memberAttribute = self::option($input, 'member-attribute') ?? (MembershipLookup::MemberUid === $lookup ? 'memberUid' : (null !== $lookup ? 'member' : $connection->memberAttribute()));
            $groupBase = self::option($input, 'group-base-dn');
            $connection->changeGroupSearch(
                null === $groupBase ? ($connection->hasOwnGroupBaseDn() ? $connection->groupBaseDn() : null) : $groupBase,
                self::option($input, 'group-filter') ?? $connection->groupFilter(),
                self::option($input, 'group-name-attribute') ?? $connection->groupNameAttribute(),
                $lookup ?? $connection->membershipLookup(),
                $memberAttribute,
                $now,
            );
            $departures = self::option($input, 'max-departures');
            if (null !== $departures) {
                $connection->changeDepartureLimit(1 === preg_match('/^\d{1,3}$/', $departures) ? (int) $departures : 0, $now);
            }
            $timeout = self::option($input, 'timeout');
            if (null !== $timeout) {
                $connection->changeTimeout(1 === preg_match('/^\d{1,2}$/', $timeout) ? (int) $timeout : 0, $now);
            }
        } catch (\InvalidArgumentException $e) {
            $output->writeln('<error>'.$e->getMessage().'</error>');

            return Command::INVALID;
        }

        $password = null;
        if ('' === $connection->encryptedBindPassword() || true === $input->getOption('bind-password') || true === $input->getOption('password-stdin')) {
            $helper = $this->getHelper('question');
            \assert($helper instanceof QuestionHelper);
            $password = PasswordPrompt::ask($helper, $input, $output, 'Service account password', true === $input->getOption('password-stdin'));
            if (null === $password) {
                return Command::INVALID;
            }
        }

        try {
            $this->connections->save($connection, $password, Actor::cli());
        } catch (\InvalidArgumentException $e) {
            $output->writeln('<error>'.$e->getMessage().'</error>');

            return Command::INVALID;
        } finally {
            if (null !== $password) {
                sodium_memzero($password);
            }
        }
        $output->writeln(\sprintf('Directory connection of %s saved. Test it with keystead:directory:test %s.', $prefix, $prefix));

        return Command::SUCCESS;
    }

    private static function option(InputInterface $input, string $name): ?string
    {
        $value = $input->getOption($name);

        return \is_string($value) ? $value : null;
    }

    private static function readFile(string $path): string
    {
        if (!is_file($path) || !is_readable($path) || filesize($path) > DirectoryConnection::MAX_CA_LENGTH) {
            throw new \InvalidArgumentException('The CA file cannot be read (or is larger than 64 KiB).');
        }

        return (string) file_get_contents($path);
    }
}
