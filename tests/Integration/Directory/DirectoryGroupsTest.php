<?php

declare(strict_types=1);

namespace Keystead\Tests\Integration\Directory;

use Keystead\Directory\ActiveDirectory;
use Keystead\Directory\DirectoryEntries;
use Keystead\Directory\DirectoryGroups;
use Keystead\Directory\Domain\DirectoryConnection;
use Keystead\Directory\Domain\MembershipLookup;
use Keystead\Directory\Ldap\LdapClient;
use Keystead\Directory\LdapDirectory;
use Keystead\Directory\MembersOf;
use Keystead\Tests\Support\TestDirectories;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;

/**
 * Group lookups against the test directories: nested groups in OpenLDAP
 * (member DNs) and Active Directory (matching rule in chain, primary
 * group), posixGroup by login name.
 */
#[CoversClass(DirectoryGroups::class)]
#[CoversClass(DirectoryEntries::class)]
#[CoversClass(MembersOf::class)]
#[CoversClass(ActiveDirectory::class)]
#[Group('directory')]
final class DirectoryGroupsTest extends KernelTestCase
{
    private DirectoryGroups $groups;
    private LdapDirectory $directory;

    protected function setUp(): void
    {
        TestDirectories::tlsDirectory();
        $this->groups = self::getContainer()->get(DirectoryGroups::class);
        $this->directory = self::getContainer()->get(LdapDirectory::class);
    }

    public function testOpenLdapNestedGroupsByMemberDn(): void
    {
        $connection = TestDirectories::openLdap();
        $client = LdapClient::open($connection, 'reader-password-123');
        try {
            $names = array_map(static fn ($g): string => $g->name, $this->groups->search($client, $connection, ''));
            self::assertSame(['developers', 'helpdesk', 'it-operations', 'keystead-admins'], $names);
            self::assertSame(['helpdesk'], array_map(static fn ($g): string => $g->name, $this->groups->search($client, $connection, 'DESK')));
            self::assertSame([], $this->groups->search($client, $connection, 'help*'), 'the query is escaped');

            $operations = $this->groups->findByName($client, $connection, 'it-operations');
            self::assertNotNull($operations);
            self::assertEquals($operations, $this->groups->findById($client, $connection, $operations->id));
            self::assertNull($this->groups->findByName($client, $connection, '*'), 'the name is escaped');

            $carol = $this->directory->find($client, $connection, 'carol');
            self::assertNotNull($carol);
            self::assertEqualsCanonicalizing(
                [$this->id($client, $connection, 'helpdesk'), $operations->id],
                $this->groups->groupsOf($client, $connection, $carol),
                'helpdesk directly, it-operations through helpdesk',
            );

            $members = $this->groups->membersOf($client, $connection, $operations);
            self::assertSame([], $members->ids);
            self::assertEqualsCanonicalizing(
                ['uid=alice,ou=people,dc=example,dc=test', 'uid=bob,ou=people,dc=example,dc=test', 'uid=carol,ou=people,dc=example,dc=test'],
                $members->keys,
            );
        } finally {
            $client->close();
        }
    }

    public function testPosixGroupsByLoginName(): void
    {
        $connection = TestDirectories::openLdap();
        $connection->changeGroupSearch('ou=groups,dc=example,dc=test', '(objectClass=posixGroup)', 'cn', MembershipLookup::MemberUid, 'memberUid', new \DateTimeImmutable());
        $client = LdapClient::open($connection, 'reader-password-123');
        try {
            $developers = $this->groups->findByName($client, $connection, 'developers');
            self::assertNotNull($developers);
            self::assertEqualsCanonicalizing(['bob', 'carol'], $this->groups->membersOf($client, $connection, $developers)->keys);
            $bob = $this->directory->find($client, $connection, 'bob');
            self::assertNotNull($bob);
            self::assertSame([$developers->id], $this->groups->groupsOf($client, $connection, $bob));
        } finally {
            $client->close();
        }
    }

    public function testActiveDirectoryNestedAndPrimaryGroups(): void
    {
        $connection = TestDirectories::samba();
        $client = LdapClient::open($connection, 'keystead-reader-password-123');
        try {
            $operations = $this->groups->findByName($client, $connection, 'it-operations');
            $domainUsers = $this->groups->findByName($client, $connection, 'Domain Users');
            self::assertNotNull($operations);
            self::assertNotNull($domainUsers);
            self::assertMatchesRegularExpression('/^[0-9a-f]{8}-[0-9a-f]{4}-/', $operations->id);
            self::assertEquals($operations, $this->groups->findById($client, $connection, $operations->id), 'found again by objectGUID');

            $carol = $this->directory->find($client, $connection, 'carol');
            self::assertNotNull($carol);
            $carolGroups = $this->groups->groupsOf($client, $connection, $carol);
            self::assertContains($operations->id, $carolGroups, 'through helpdesk (matching rule in chain)');
            self::assertContains($this->id($client, $connection, 'helpdesk'), $carolGroups);
            self::assertContains($domainUsers->id, $carolGroups, 'the primary group');
            self::assertNotContains($this->id($client, $connection, 'keystead-admins'), $carolGroups);

            self::assertContains($carol->identity->externalId, $this->groups->membersOf($client, $connection, $operations)->ids);
            $alice = $this->directory->find($client, $connection, 'alice');
            self::assertNotNull($alice);
            self::assertContains($alice->identity->externalId, $this->groups->membersOf($client, $connection, $domainUsers)->ids, 'members by primaryGroupID');
        } finally {
            $client->close();
        }
    }

    private function id(LdapClient $client, DirectoryConnection $connection, string $name): string
    {
        $group = $this->groups->findByName($client, $connection, $name);
        self::assertNotNull($group);

        return $group->id;
    }
}
