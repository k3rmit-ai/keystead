<?php

declare(strict_types=1);

namespace Keystead\Tests\Functional\Admin;

use Doctrine\DBAL\Connection;
use Doctrine\ORM\EntityManagerInterface;
use Keystead\Access\Permission;
use Keystead\Admin\Http\UserAdministrationController;
use Keystead\Audit\Actor;
use Keystead\Identity\Account\TenantRole;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Account\UserAdministration;
use Keystead\Identity\Account\UserAdministrationRefused;
use Keystead\Identity\Security\AuthenticatedAccount;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tenancy\TenantDataEraser;
use Keystead\Tests\Support\AccountFixtures;
use Keystead\Vault\Domain\Folder;
use Keystead\Vault\Domain\Item;
use Keystead\Vault\Domain\ItemMetadata;
use Keystead\Vault\Domain\ItemType;
use Keystead\Vault\Domain\SecretFields;
use Keystead\Vault\UserDeletionSubscriber;
use Keystead\Vault\Vault;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;

/**
 * Deleting a disabled account (ASVS V14.2.4): personal data goes, shared
 * items stay readable for the others, and nothing is left unreadable.
 */
#[CoversClass(UserAdministration::class)]
#[CoversClass(UserAdministrationController::class)]
#[CoversClass(UserDeletionSubscriber::class)]
#[CoversClass(Vault::class)]
#[Group('database')]
final class UserDeletionTest extends WebTestCase
{
    private KernelBrowser $client;
    private AccountFixtures $fixtures;
    private Tenant $tenant;
    private TenantUser $admin;
    private TenantUser $leaver;
    private TenantUser $stayer;
    private string $secret;
    private int $step = -1;

    protected function setUp(): void
    {
        $this->client = self::createClient([], ['HTTP_ACCEPT_LANGUAGE' => 'en']);
        $this->fixtures = new AccountFixtures(self::getContainer());
        $this->tenant = $this->fixtures->tenant('DELUSER');
        $this->admin = $this->fixtures->user($this->tenant, 'boss', TenantRole::TenantAdmin);
        [$this->secret] = $this->fixtures->enableTotp($this->admin, $this->tenant);
        $this->leaver = $this->fixtures->user($this->tenant, 'leaver', TenantRole::Manager);
        $this->stayer = $this->fixtures->user($this->tenant, 'stayer');
    }

    protected function tearDown(): void
    {
        $container = self::getContainer();
        $container->get(Connection::class)->transactional(fn () => $container->get(TenantDataEraser::class)->erase($this->tenant->id()));
        $this->fixtures->cleanUp();
        parent::tearDown();
    }

    public function testADisabledAccountIsDeletedAndSharedItemsStay(): void
    {
        $sharedItemId = $this->inTenant(function (Vault $vault): string {
            $boss = $this->reload($this->admin);
            $leaver = $this->reload($this->leaver);
            $vault->createItem($vault->personalRoot($leaver), ItemType::Login, new ItemMetadata('Leaver personal'), new SecretFields(['password' => 'p1']), $leaver);
            $folder = $vault->createFolder('Team', null, $boss);
            $vault->setAccess($folder, $leaver, Permission::Manage, $boss);
            $vault->setAccess($folder, $this->reload($this->stayer), Permission::Read, $boss);

            return $vault->createItem($this->folder($folder->id()), ItemType::Login, new ItemMetadata('Team login'), new SecretFields(['password' => 'shared-pw']), $this->reload($this->leaver))->id();
        });
        $administration = self::getContainer()->get(UserAdministration::class);
        $actor = Actor::of(\Keystead\Audit\ActorType::User, $this->admin->id(), 'boss');

        // Active accounts are not deleted.
        try {
            $this->inTenant(fn () => $administration->delete($this->leaver->id(), $this->reload($this->admin), $actor));
            self::fail('An active account was deleted.');
        } catch (UserAdministrationRefused $e) {
            self::assertSame(UserAdministrationRefused::ACTIVE, $e->reason);
        }
        $this->inTenant(fn () => $administration->disable($this->leaver->id(), $this->reload($this->admin), $actor));

        // The form needs the user name typed again and a fresh code.
        $this->signIn();
        $crawler = $this->client->request('GET', '/settings/users/'.$this->leaver->id());
        $form = $crawler->selectButton('Delete account')->form(['confirm_username' => 'someone', 'code' => $this->code()]);
        $this->client->submit($form);
        self::assertResponseStatusCodeSame(422);
        self::assertSelectorTextContains('[role=alert]', 'does not match');

        $crawler = $this->client->request('GET', '/settings/users/'.$this->leaver->id());
        $this->client->submit($crawler->selectButton('Delete account')->form(['confirm_username' => 'leaver', 'code' => $this->code()]));
        self::assertResponseRedirects('/settings/users');

        $connection = self::getContainer()->get(Connection::class);
        self::assertFalse($connection->fetchOne('SELECT id FROM users WHERE id = ?', [$this->leaver->id()]));
        self::assertEquals(0, $connection->fetchOne("SELECT COUNT(*) FROM items WHERE tenant_id = ? AND title = 'Leaver personal'", [$this->tenant->id()->value]));
        self::assertEquals(0, $connection->fetchOne('SELECT COUNT(*) FROM folders WHERE owner_id = ?', [$this->leaver->id()]));
        self::assertEquals(0, $connection->fetchOne('SELECT COUNT(*) FROM item_key_shares WHERE principal_id = ?', [$this->leaver->id()]));
        self::assertEquals(1, $connection->fetchOne("SELECT COUNT(*) FROM audit_events WHERE tenant_id = ? AND action = 'account.deleted' AND subject_id = ?", [$this->tenant->id()->value, $this->leaver->id()]));
        $this->inTenant(function (Vault $vault) use ($sharedItemId): void {
            $item = self::getContainer()->get(EntityManagerInterface::class)->find(Item::class, $sharedItemId);
            self::assertInstanceOf(Item::class, $item);
            self::assertSame('shared-pw', $vault->reveal($item, $this->reload($this->stayer))->get('password'));
        });
    }

    public function testTheOnlyManagerOfATopLevelFolderIsNotDeleted(): void
    {
        $this->inTenant(function (Vault $vault): void {
            $leaver = $this->reload($this->leaver);
            $folder = $vault->createFolder('Leaver owns this', null, $leaver);
            $vault->createItem($this->folder($folder->id()), ItemType::Note, new ItemMetadata('Only theirs'), new SecretFields(['note' => 'x']), $this->reload($this->leaver));
        });
        $administration = self::getContainer()->get(UserAdministration::class);
        $actor = Actor::of(\Keystead\Audit\ActorType::User, $this->admin->id(), 'boss');
        $this->inTenant(fn () => $administration->disable($this->leaver->id(), $this->reload($this->admin), $actor));

        try {
            $this->inTenant(fn () => $administration->delete($this->leaver->id(), $this->reload($this->admin), $actor));
            self::fail('The last manager was deleted.');
        } catch (UserAdministrationRefused $e) {
            self::assertContains($e->reason, [UserAdministrationRefused::LAST_MANAGER, UserAdministrationRefused::ORPHAN]);
        }
        self::assertNotFalse(self::getContainer()->get(Connection::class)->fetchOne('SELECT id FROM users WHERE id = ?', [$this->leaver->id()]));
    }

    private function signIn(): void
    {
        $admin = $this->inTenant(fn (): TenantUser => $this->reload($this->admin));
        $this->client->loginUser(AuthenticatedAccount::forTenantUser($admin, $this->tenant->prefix()->value), 'main');
    }

    private function code(): string
    {
        return AccountFixtures::code($this->secret, $this->step++);
    }

    private function folder(string $id): Folder
    {
        $folder = self::getContainer()->get(EntityManagerInterface::class)->find(Folder::class, $id);
        self::assertInstanceOf(Folder::class, $folder);

        return $folder;
    }

    private function reload(TenantUser $user): TenantUser
    {
        $managed = self::getContainer()->get(EntityManagerInterface::class)->find(TenantUser::class, $user->id());
        self::assertInstanceOf(TenantUser::class, $managed);

        return $managed;
    }

    /**
     * @template T
     *
     * @param callable(Vault): T $callback
     *
     * @return T
     */
    private function inTenant(callable $callback): mixed
    {
        $container = self::getContainer();
        $container->get(EntityManagerInterface::class)->clear();

        return $container->get(TenantContext::class)->runAs($this->tenant->id(), static fn (): mixed => $callback($container->get(Vault::class)));
    }
}
