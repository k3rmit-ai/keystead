<?php

declare(strict_types=1);

namespace Keystead\Tests\Unit\Directory;

use Keystead\Directory\ActiveDirectory;
use Keystead\Directory\DirectoryEntries;
use Keystead\Directory\DirectoryMappings;
use Keystead\Directory\Domain\DirectoryConnection;
use Keystead\Directory\Domain\DirectoryGroup;
use Keystead\Directory\Domain\DirectoryGroupMapping;
use Keystead\Directory\Domain\MembershipLookup;
use Keystead\Directory\Domain\TransportSecurity;
use Keystead\Directory\Ldap\LdapEntry;
use Keystead\Identity\Account\TenantRole;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Directory\DirectoryIdentity;
use Keystead\Identity\Group\Group;
use Keystead\Identity\Group\GroupSource;
use Keystead\Tenancy\Domain\AuthSource;
use Keystead\Tenancy\Domain\TenantId;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

#[CoversClass(ActiveDirectory::class)]
#[CoversClass(DirectoryEntries::class)]
#[CoversClass(DirectoryMappings::class)]
#[CoversClass(DirectoryConnection::class)]
#[CoversClass(DirectoryGroup::class)]
#[CoversClass(DirectoryGroupMapping::class)]
#[CoversClass(TenantUser::class)]
final class DirectoryGroupValuesTest extends TestCase
{
    public function testGuidBytesInvertGuid(): void
    {
        $bytes = random_bytes(16);
        $guid = ActiveDirectory::guid($bytes);
        self::assertIsString($guid);
        self::assertSame($bytes, ActiveDirectory::guidBytes($guid));
        self::assertSame($bytes, ActiveDirectory::guidBytes(strtoupper($guid)));
        self::assertNull(ActiveDirectory::guidBytes('not-a-guid'));
        self::assertNull(ActiveDirectory::guidBytes($guid.'0'));
    }

    public function testSidsAndPrimaryGroups(): void
    {
        // S-1-5-21-1-2-3-1104: revision 1, 5 sub-authorities, authority 5.
        $user = "\x01\x05\x00\x00\x00\x00\x00\x05".pack('V*', 21, 1, 2, 3, 1104);
        self::assertSame(1104, ActiveDirectory::rid($user));
        $primary = ActiveDirectory::primaryGroupSid($user, '513');
        self::assertSame("\x01\x05\x00\x00\x00\x00\x00\x05".pack('V*', 21, 1, 2, 3, 513), $primary);
        self::assertSame(513, ActiveDirectory::rid($primary));

        self::assertNull(ActiveDirectory::primaryGroupSid($user, 'x'));
        self::assertNull(ActiveDirectory::primaryGroupSid($user, '99999999999'));
        self::assertNull(ActiveDirectory::primaryGroupSid(null, '513'));
        self::assertNull(ActiveDirectory::primaryGroupSid(substr($user, 0, -1), '513'), 'truncated');
        self::assertNull(ActiveDirectory::rid("\x02".substr($user, 1)), 'unknown revision');
        self::assertSame('\\01\\ff\\2a', ActiveDirectory::filterBytes("\x01\xff*"));
        self::assertSame('', ActiveDirectory::filterBytes(''));
    }

    public function testDnsAndIdsAreComparedInOneForm(): void
    {
        self::assertSame('cn=helpdesk,ou=groups,dc=example,dc=test', DirectoryEntries::normalizeDn(' CN=Helpdesk, OU=Groups ,dc = example,DC=test '));

        $ldap = self::connection(AuthSource::Ldap);
        self::assertSame('(entryUUID=abc\\2a\\29)', DirectoryEntries::idFilter($ldap, 'abc*)'));
        self::assertSame('abcd-ef', DirectoryEntries::id(new LdapEntry('cn=x', ['entryuuid' => [' ABCD-EF ']]), $ldap));
        self::assertNull(DirectoryEntries::id(new LdapEntry('cn=x', ['entryuuid' => ['a', 'b']]), $ldap), 'exactly one value');
        self::assertNull(DirectoryEntries::id(new LdapEntry('cn=x', []), $ldap));

        $ad = self::connection(AuthSource::ActiveDirectory);
        $guid = '01020304-0506-0708-090a-0b0c0d0e0f10';
        self::assertSame('(objectGUID=\\04\\03\\02\\01\\06\\05\\08\\07\\09\\0a\\0b\\0c\\0d\\0e\\0f\\10)', DirectoryEntries::idFilter($ad, $guid));
        self::assertNull(DirectoryEntries::idFilter($ad, 'x)(objectClass=*'));
    }

    public function testGroupSearchSettings(): void
    {
        $ldap = self::connection(AuthSource::Ldap);
        self::assertSame(MembershipLookup::MemberDn, $ldap->membershipLookup());
        self::assertSame('ou=x,dc=example', $ldap->groupBaseDn(), 'groups below the base DN by default');
        $ldap->changeGroupSearch('ou=groups,dc=example', '(objectClass=posixGroup)', 'cn', MembershipLookup::MemberUid, 'memberUid', new \DateTimeImmutable());
        self::assertSame('ou=groups,dc=example', $ldap->groupBaseDn());
        self::assertTrue($ldap->hasOwnGroupBaseDn());

        $this->expectException(\InvalidArgumentException::class);
        $ldap->changeGroupSearch(null, '(objectClass=group)', 'cn', MembershipLookup::ActiveDirectory, 'member', new \DateTimeImmutable());
    }

    public function testDepartureLimit(): void
    {
        $connection = self::connection(AuthSource::ActiveDirectory);
        self::assertSame(3, $connection->maxDepartures(0));
        self::assertSame(3, $connection->maxDepartures(30));
        self::assertSame(10, $connection->maxDepartures(100));
        $connection->changeDepartureLimit(50, new \DateTimeImmutable());
        self::assertSame(50, $connection->maxDepartures(100));

        $this->expectException(\InvalidArgumentException::class);
        $connection->changeDepartureLimit(0, new \DateTimeImmutable());
    }

    public function testTheStrongestMappedRoleWins(): void
    {
        $tenant = TenantId::generate();
        $mirror = new Group($tenant, 'IT', '', GroupSource::Directory, new \DateTimeImmutable());
        $mappings = [
            new DirectoryGroupMapping($tenant, new DirectoryGroup('g-admins', 'cn=admins', 'admins'), TenantRole::TenantAdmin, null, new \DateTimeImmutable()),
            new DirectoryGroupMapping($tenant, new DirectoryGroup('g-it', 'cn=it', 'it'), TenantRole::Manager, $mirror, new \DateTimeImmutable()),
            new DirectoryGroupMapping($tenant, new DirectoryGroup('g-audit', 'cn=audit', 'audit'), TenantRole::ReadOnly, null, new \DateTimeImmutable()),
        ];

        $both = DirectoryMappings::assignment($mappings, ['g-it', 'g-admins', 'g-other']);
        self::assertSame(TenantRole::TenantAdmin, $both->role);
        self::assertSame([$mirror->id()], $both->groupIds);

        self::assertSame(TenantRole::ReadOnly, DirectoryMappings::assignment($mappings, ['g-audit'])->role);
        $none = DirectoryMappings::assignment($mappings, ['g-other']);
        self::assertSame(TenantRole::User, $none->role, 'with role mappings, everybody else is a user');
        self::assertSame([], $none->groupIds);

        $groupsOnly = [new DirectoryGroupMapping($tenant, new DirectoryGroup('g-it', 'cn=it', 'it'), null, $mirror, new \DateTimeImmutable())];
        self::assertNull(DirectoryMappings::assignment($groupsOnly, ['g-it'])->role, 'without role mappings, roles stay with Keystead');
        self::assertNull(DirectoryMappings::assignment([], [])->role);
    }

    public function testMappingsNeedARoleOrAMirror(): void
    {
        $tenant = TenantId::generate();
        $group = new DirectoryGroup('g', 'cn=g', "Na\u{200B}me\n");
        self::assertSame('Na me', $group->name, 'control and format characters removed');

        $this->expectException(\InvalidArgumentException::class);
        new DirectoryGroupMapping($tenant, $group, null, null, new \DateTimeImmutable());
    }

    public function testOnlyDirectoryGroupsMirror(): void
    {
        $tenant = TenantId::generate();
        $this->expectException(\InvalidArgumentException::class);
        new DirectoryGroupMapping($tenant, new DirectoryGroup('g', 'cn=g', 'g'), null, new Group($tenant, 'Local', '', GroupSource::Local, new \DateTimeImmutable()), new \DateTimeImmutable());
    }

    public function testTheDirectoryGivesBackOnlyWhatItTookAway(): void
    {
        $user = TenantUser::fromDirectory(TenantId::generate(), new DirectoryIdentity('id-1', 'bob', 'Bob', null), 'hash', new \DateTimeImmutable());
        self::assertTrue($user->matchesDirectory(new DirectoryIdentity('id-1', 'bob', 'Bob', 'not an address')));
        self::assertFalse($user->matchesDirectory(new DirectoryIdentity('id-1', 'bob', 'Bobby', null)));

        self::assertTrue($user->disableByDirectory());
        self::assertTrue($user->isDisabledByDirectory());
        self::assertFalse($user->disableByDirectory(), 'already disabled');
        self::assertTrue($user->enableByDirectory());
        self::assertTrue($user->isActive());

        $user->disable();
        self::assertFalse($user->isDisabledByDirectory(), 'an administrator disabled it');
        self::assertFalse($user->enableByDirectory());
        self::assertFalse($user->isActive());

        $local = new TenantUser(TenantId::generate(), 'local', 'Local', 'hash', TenantRole::User, new \DateTimeImmutable());
        $this->expectException(\LogicException::class);
        $local->disableByDirectory();
    }

    private static function connection(AuthSource $type): DirectoryConnection
    {
        return new DirectoryConnection(TenantId::generate(), $type, ['dc1.example'], TransportSecurity::Ldaps, null, 'cn=reader,dc=example', 'ou=x,dc=example', new \DateTimeImmutable());
    }
}
