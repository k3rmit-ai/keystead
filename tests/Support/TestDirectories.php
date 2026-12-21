<?php

declare(strict_types=1);

namespace Keystead\Tests\Support;

use Keystead\Audit\Actor;
use Keystead\Directory\DirectoryConnections;
use Keystead\Directory\Domain\DirectoryConnection;
use Keystead\Directory\Domain\MembershipLookup;
use Keystead\Directory\Domain\TransportSecurity;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\AuthSource;
use Keystead\Tenancy\Domain\Tenant;
use PHPUnit\Framework\TestCase;
use Psr\Container\ContainerInterface;

/**
 * The test directories (docker/directory): OpenLDAP and a Samba AD domain
 * controller, each with its own test CA. Locally:
 *
 *   tools/directory/make-certs.sh
 *   docker compose --profile directory up -d openldap samba
 *   docker compose run --rm -e KEYSTEAD_TEST_DIRECTORIES=/app/var/directory-tls php vendor/bin/phpunit --group directory
 *
 * In CI: tools/directory/start.sh (host ports, see the Tests job).
 * Tests using them are skipped unless KEYSTEAD_TEST_DIRECTORIES points at
 * the folder with the test certificates.
 */
final class TestDirectories
{
    public static function tlsDirectory(): string
    {
        $dir = getenv('KEYSTEAD_TEST_DIRECTORIES');
        if (!\is_string($dir) || '' === $dir || !is_file($dir.'/ca-openldap.crt')) {
            TestCase::markTestSkipped('Test directories not available (set KEYSTEAD_TEST_DIRECTORIES, see tests/Support/TestDirectories.php).');
        }

        return rtrim($dir, '/');
    }

    public static function host(string $name): string
    {
        $host = getenv('KEYSTEAD_TEST_'.strtoupper($name).'_HOST');

        return \is_string($host) && '' !== $host ? $host : $name;
    }

    public static function openLdap(?string $ca = 'ca-openldap', TransportSecurity $transport = TransportSecurity::StartTls): DirectoryConnection
    {
        $dir = self::tlsDirectory();
        $connection = new DirectoryConnection(
            \Keystead\Tenancy\Domain\TenantId::generate(),
            AuthSource::Ldap,
            [self::host('openldap')],
            $transport,
            null === $ca ? null : (string) file_get_contents($dir.'/'.$ca.'.crt'),
            'cn=keystead-reader,ou=service,dc=example,dc=test',
            'ou=people,dc=example,dc=test',
            new \DateTimeImmutable(),
        );
        $connection->changeUserSearch('(&(objectClass=inetOrgPerson)(!(employeeType=disabled)))', 'uid', 'displayName', 'mail', 'entryUUID', new \DateTimeImmutable());
        $connection->changeGroupSearch('ou=groups,dc=example,dc=test', $connection->groupFilter(), 'cn', MembershipLookup::MemberDn, 'member', new \DateTimeImmutable());

        return $connection;
    }

    public static function samba(string $ca = 'ca-samba', TransportSecurity $transport = TransportSecurity::Ldaps): DirectoryConnection
    {
        $dir = self::tlsDirectory();

        return new DirectoryConnection(
            \Keystead\Tenancy\Domain\TenantId::generate(),
            AuthSource::ActiveDirectory,
            [self::host('samba')],
            $transport,
            (string) file_get_contents($dir.'/'.$ca.'.crt'),
            'keystead-reader@acme.test',
            'DC=acme,DC=test',
            new \DateTimeImmutable(),
        );
    }

    /**
     * @template T of object
     *
     * @param class-string<T> $id
     *
     * @return T
     */
    private static function service(ContainerInterface $container, string $id): object
    {
        $service = $container->get($id);
        \assert($service instanceof $id);

        return $service;
    }

    /**
     * Stores a connection like $template for $tenant.
     */
    public static function configure(ContainerInterface $container, Tenant $tenant, DirectoryConnection $template, string $bindPassword): void
    {
        $context = self::service($container, TenantContext::class);
        $connections = self::service($container, DirectoryConnections::class);
        $context->runAs($tenant->id(), static function () use ($connections, $tenant, $template, $bindPassword): void {
            $connection = new DirectoryConnection($tenant->id(), $template->type(), $template->hosts(), $template->transport(), $template->caCertificates(), $template->bindDn(), $template->baseDn(), new \DateTimeImmutable());
            $connection->changeUserSearch($template->userFilter(), $template->loginAttribute(), $template->displayNameAttribute(), $template->emailAttribute(), $template->idAttribute(), new \DateTimeImmutable());
            $connection->changeGroupSearch($template->hasOwnGroupBaseDn() ? $template->groupBaseDn() : null, $template->groupFilter(), $template->groupNameAttribute(), $template->membershipLookup(), $template->memberAttribute(), new \DateTimeImmutable());
            $connections->save($connection, $bindPassword, Actor::system('test'));
        });
    }
}
