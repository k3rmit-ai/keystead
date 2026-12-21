<?php

declare(strict_types=1);

namespace Keystead\Tests\Unit\Directory;

use Keystead\Directory\ActiveDirectory;
use Keystead\Directory\Domain\DirectoryConnection;
use Keystead\Directory\Domain\TransportSecurity;
use Keystead\Tenancy\Domain\AuthSource;
use Keystead\Tenancy\Domain\TenantId;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

#[CoversClass(ActiveDirectory::class)]
#[CoversClass(DirectoryConnection::class)]
#[CoversClass(TransportSecurity::class)]
final class DirectoryValuesTest extends TestCase
{
    public function testAccountStates(): void
    {
        $now = new \DateTimeImmutable('2026-12-21 12:00:00 UTC');
        self::assertTrue(ActiveDirectory::isUsable('512', '9223372036854775807', $now));
        self::assertTrue(ActiveDirectory::isUsable('512', '0', $now));
        self::assertTrue(ActiveDirectory::isUsable(null, null, $now));
        self::assertFalse(ActiveDirectory::isUsable('514', '0', $now), 'disabled');
        self::assertFalse(ActiveDirectory::isUsable('528', '0', $now), 'locked');
        self::assertFalse(ActiveDirectory::isUsable('512', '132223104000000000', $now), 'expired 2020');
        // 2030-01-01 in Windows file time.
        self::assertTrue(ActiveDirectory::isUsable('512', (string) ((1893456000 + 11644473600) * 10_000_000), $now));
        self::assertFalse(ActiveDirectory::isUsable('abc', '0', $now));
        self::assertFalse(ActiveDirectory::isUsable('512', '-5', $now));
    }

    public function testGuidFormat(): void
    {
        // Bytes as stored by AD for 01020304-0506-0708-090a-0b0c0d0e0f10.
        $binary = hex2bin('0403020106050807090a0b0c0d0e0f10');
        self::assertIsString($binary);
        self::assertSame('01020304-0506-0708-090a-0b0c0d0e0f10', ActiveDirectory::guid($binary));
        self::assertNull(ActiveDirectory::guid('short'));
    }

    public function testDefaultsAndServers(): void
    {
        $ad = new DirectoryConnection(TenantId::generate(), AuthSource::ActiveDirectory, ['dc1.acme.local', 'dc2.acme.local:3269', '[fd00::1]'], TransportSecurity::Ldaps, null, 'svc@acme.local', 'DC=acme,DC=local', new \DateTimeImmutable());
        self::assertSame('sAMAccountName', $ad->loginAttribute());
        self::assertSame('objectGUID', $ad->idAttribute());
        self::assertSame([['dc1.acme.local', 636], ['dc2.acme.local', 3269], ['[fd00::1]', 636]], $ad->servers());

        $ldap = new DirectoryConnection(TenantId::generate(), AuthSource::Ldap, ['ldap.example.test'], TransportSecurity::StartTls, null, 'cn=reader,dc=example,dc=test', 'dc=example,dc=test', new \DateTimeImmutable());
        self::assertSame('uid', $ldap->loginAttribute());
        self::assertSame([['ldap.example.test', 389]], $ldap->servers());
    }

    /**
     * @return iterable<string, array{\Closure(): mixed}>
     */
    public static function invalid(): iterable
    {
        $make = static fn (array $hosts = ['dc1'], string $bindDn = 'cn=a,dc=b', string $baseDn = 'dc=b', ?string $ca = null, AuthSource $type = AuthSource::Ldap): DirectoryConnection => new DirectoryConnection(TenantId::generate(), $type, array_values(array_filter($hosts, \is_string(...))), TransportSecurity::Ldaps, $ca, $bindDn, $baseDn, new \DateTimeImmutable());
        yield 'no host' => [static fn () => $make([])];
        yield 'scheme in host' => [static fn () => $make(['ldap://dc1'])];
        yield 'bad port' => [static fn () => $make(['dc1:70000'])];
        yield 'bad base DN' => [static fn () => $make(baseDn: 'not a dn')];
        yield 'control character' => [static fn () => $make(bindDn: "cn=a\n,dc=b")];
        yield 'not PEM' => [static fn () => $make(ca: 'hello')];
        yield 'entra is no LDAP directory' => [static fn () => $make(type: AuthSource::Entra)];
        yield 'filter without parentheses' => [static fn () => $make()->changeUserSearch('objectClass=person', 'uid', 'cn', 'mail', 'entryUUID', new \DateTimeImmutable())];
        yield 'unbalanced filter' => [static fn () => $make()->changeUserSearch('(&(objectClass=person)', 'uid', 'cn', 'mail', 'entryUUID', new \DateTimeImmutable())];
        yield 'bad attribute' => [static fn () => $make()->changeUserSearch('(objectClass=person)', 'uid)(x', 'cn', 'mail', 'entryUUID', new \DateTimeImmutable())];
        yield 'changeable id attribute' => [static fn () => $make()->changeUserSearch('(objectClass=person)', 'uid', 'cn', 'mail', 'mail', new \DateTimeImmutable())];
        yield 'timeout' => [static fn () => $make()->changeTimeout(0, new \DateTimeImmutable())];
    }

    #[DataProvider('invalid')]
    public function testInvalidSettingsAreRefused(\Closure $make): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $make();
    }
}
