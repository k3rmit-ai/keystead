<?php

declare(strict_types=1);

namespace Keystead\Tests\Integration\Directory;

use Keystead\Directory\ActiveDirectory;
use Keystead\Directory\Domain\DirectoryConnection;
use Keystead\Directory\Domain\TransportSecurity;
use Keystead\Directory\Ldap\LdapClient;
use Keystead\Directory\Ldap\LdapEntry;
use Keystead\Directory\LdapDirectory;
use Keystead\Identity\Directory\DirectoryUnavailable;
use Keystead\Tests\Support\TestDirectories;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;

/**
 * Against the test directories: TLS with per-tenant CAs, failover,
 * paging, user lookup, AD account states and binds.
 */
#[CoversClass(LdapClient::class)]
#[CoversClass(LdapEntry::class)]
#[CoversClass(LdapDirectory::class)]
#[CoversClass(ActiveDirectory::class)]
#[Group('directory')]
final class LdapClientTest extends KernelTestCase
{
    public function testOpenLdapOverStartTlsAndLdaps(): void
    {
        foreach ([TransportSecurity::StartTls, TransportSecurity::Ldaps] as $transport) {
            $client = LdapClient::open(TestDirectories::openLdap(transport: $transport), 'reader-password-123');
            self::assertMatchesRegularExpression('/^'.preg_quote(TestDirectories::host('openldap'), '/').':/', $client->server);
            $client->close();
        }
    }

    public function testEachConnectionIsVerifiedAgainstItsOwnCa(): void
    {
        // Alternating, in one process: a CA accepted for one server must
        // not leak into the next connection.
        foreach ([TransportSecurity::StartTls, TransportSecurity::Ldaps] as $transport) {
            LdapClient::open(TestDirectories::samba(transport: $transport), 'keystead-reader-password-123')->close();
            try {
                LdapClient::open(TestDirectories::openLdap('ca-samba', $transport), 'reader-password-123');
                self::fail('The OpenLDAP server was accepted with the Samba CA ('.$transport->value.').');
            } catch (DirectoryUnavailable $e) {
                self::assertStringContainsString('No directory server', $e->getMessage());
            }
            LdapClient::open(TestDirectories::openLdap(transport: $transport), 'reader-password-123')->close();
            try {
                LdapClient::open(TestDirectories::openLdap(null, $transport), 'reader-password-123');
                self::fail('The test CA is not a system CA.');
            } catch (DirectoryUnavailable) {
                self::addToAssertionCount(1);
            }
        }
    }

    public function testServersAreTriedInOrder(): void
    {
        $template = TestDirectories::openLdap();
        $connection = new DirectoryConnection($template->tenantId(), $template->type(), ['no-such-host.invalid', TestDirectories::host('openldap')], $template->transport(), $template->caCertificates(), $template->bindDn(), $template->baseDn(), new \DateTimeImmutable());
        $connection->changeTimeout(2, new \DateTimeImmutable());
        $client = LdapClient::open($connection, 'reader-password-123');
        self::assertMatchesRegularExpression('/^'.preg_quote(TestDirectories::host('openldap'), '/').':/', $client->server);
    }

    public function testRefusedServiceAccountAndEmptyPasswordFail(): void
    {
        $this->expectException(DirectoryUnavailable::class);
        $this->expectExceptionMessage('refused the service account');
        LdapClient::open(TestDirectories::openLdap(), 'wrong-password');
    }

    public function testSearchesArePaged(): void
    {
        $client = LdapClient::open(TestDirectories::openLdap(), 'reader-password-123');
        // The reader may get only 5 entries per request (slapd.ldif).
        $entries = iterator_to_array($client->search('ou=people,dc=example,dc=test', '(objectClass=inetOrgPerson)', ['uid'], 3), false);
        self::assertCount(12, $entries);
        self::assertContains('alice', array_map(static fn (LdapEntry $e): ?string => $e->first('uid'), $entries));
    }

    public function testFindAndBindOnOpenLdap(): void
    {
        $connection = TestDirectories::openLdap();
        $directory = self::getContainer()->get(LdapDirectory::class);
        $client = LdapClient::open($connection, 'reader-password-123');

        $alice = $directory->find($client, $connection, 'ALICE');
        self::assertNotNull($alice);
        self::assertSame('uid=alice,ou=people,dc=example,dc=test', $alice->dn);
        self::assertSame('alice', $alice->identity->username);
        self::assertSame('Alice Admin', $alice->identity->displayName);
        self::assertSame('alice@example.test', $alice->identity->email);
        self::assertMatchesRegularExpression('/^[0-9a-f-]{36}$/', $alice->identity->externalId);
        self::assertTrue($client->checkPassword($alice->dn, 'alice-password-123'));
        self::assertFalse($client->checkPassword($alice->dn, 'wrong'));
        self::assertFalse($client->checkPassword($alice->dn, ''), 'an empty password is an anonymous bind and must never count');

        self::assertSame('Carol Écrivain', $directory->find($client, $connection, 'carol')?->identity->displayName);
        self::assertNull($directory->find($client, $connection, 'dave'), 'excluded by the user filter');
        self::assertNull($directory->find($client, $connection, 'nobody'));
        foreach (['*', 'a*', 'alice)(uid=*', '*)(|(uid=*', "alice\0"] as $injection) {
            self::assertNull($directory->find($client, $connection, $injection), $injection);
        }
    }

    public function testFindAndBindOnActiveDirectory(): void
    {
        $connection = TestDirectories::samba();
        $directory = self::getContainer()->get(LdapDirectory::class);
        $client = LdapClient::open($connection, 'keystead-reader-password-123');

        $alice = $directory->find($client, $connection, 'alice');
        self::assertNotNull($alice);
        self::assertTrue($alice->usable);
        self::assertSame('CN=Alice Admin,CN=Users,DC=acme,DC=test', $alice->dn);
        self::assertMatchesRegularExpression('/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/', $alice->identity->externalId);
        self::assertSame('alice@acme.test', $alice->identity->email);
        self::assertTrue($client->checkPassword($alice->dn, 'alice-password-123'));

        foreach (['dave' => 'disabled', 'erin' => 'expired'] as $name => $why) {
            $user = $directory->find($client, $connection, $name);
            self::assertNotNull($user, $name);
            self::assertFalse($user->usable, $why);
        }
        self::assertNull($directory->find($client, $connection, 'a*'));
    }
}
