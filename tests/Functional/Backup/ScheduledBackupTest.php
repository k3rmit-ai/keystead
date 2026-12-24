<?php

declare(strict_types=1);

namespace Keystead\Tests\Functional\Backup;

use Doctrine\DBAL\Connection;
use Doctrine\ORM\EntityManagerInterface;
use Keystead\Backup\BackupAlert;
use Keystead\Backup\BackUpAllTenants;
use Keystead\Backup\BackUpAllTenantsHandler;
use Keystead\Backup\BackupStatus;
use Keystead\Backup\BackUpTenant;
use Keystead\Backup\BackUpTenantHandler;
use Keystead\Backup\Http\BackupStatusExtension;
use Keystead\Backup\TenantBackups;
use Keystead\Identity\Account\PlatformAdmin;
use Keystead\Identity\Account\TenantRole;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Security\AuthenticatedAccount;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tenancy\Domain\TenantId;
use Keystead\Tenancy\TenantDataEraser;
use Keystead\Tests\Support\AccountFixtures;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\Filesystem\Filesystem;
use Symfony\Component\Messenger\Transport\InMemory\InMemoryTransport;
use Symfony\Component\Mime\Email;

/**
 * The daily backups in the worker, the alert on failure and the status in
 * the platform and tenant administration (ADR 0042).
 */
#[CoversClass(BackUpAllTenantsHandler::class)]
#[CoversClass(BackUpTenantHandler::class)]
#[CoversClass(BackupAlert::class)]
#[CoversClass(BackupStatus::class)]
#[CoversClass(BackupStatusExtension::class)]
#[Group('database')]
final class ScheduledBackupTest extends WebTestCase
{
    private KernelBrowser $client;
    private AccountFixtures $fixtures;
    private Tenant $tenant;

    protected function setUp(): void
    {
        $this->client = self::createClient([], ['HTTP_ACCEPT_LANGUAGE' => 'en']);
        $this->fixtures = new AccountFixtures(self::getContainer());
        $this->tenant = $this->fixtures->tenant('NIGHTLY');
    }

    protected function tearDown(): void
    {
        $container = self::getContainer();
        foreach ($container->get(TenantBackups::class)->list($this->tenant->id()) as $file) {
            new Filesystem()->remove($file);
        }
        $container->get(Connection::class)->transactional(fn () => $container->get(TenantDataEraser::class)->erase($this->tenant->id()));
        $this->fixtures->cleanUp();
        parent::tearDown();
    }

    public function testEveryTenantIsQueuedAndBackedUp(): void
    {
        $container = self::getContainer();
        $container->get(BackUpAllTenantsHandler::class)(new BackUpAllTenants());
        $transport = $container->get('messenger.transport.async');
        self::assertInstanceOf(InMemoryTransport::class, $transport);
        $queued = array_map(static fn ($envelope): string => $envelope->getMessage() instanceof BackUpTenant ? $envelope->getMessage()->tenantId : '', $transport->getSent());
        self::assertContains($this->tenant->id()->value, $queued);

        self::assertNull($container->get(BackupStatus::class)->latest($this->tenant->id()));
        $container->get(BackUpTenantHandler::class)(new BackUpTenant($this->tenant->id()->value));

        self::assertCount(1, $container->get(TenantBackups::class)->list($this->tenant->id()));
        $status = $container->get(BackupStatus::class)->latest($this->tenant->id());
        self::assertNotNull($status);
        self::assertTrue($status['ok']);
        self::assertGreaterThan(0, $status['bytes']);
        self::assertQueuedEmailCount(0);

        // The platform's tenant page and the tenant administration show it.
        $admin = $this->fixtures->admin('backup-viewer');
        $this->fixtures->enableTotp($admin);
        $this->client->loginUser(AuthenticatedAccount::forPlatformAdmin($this->reloadAdmin($admin)), 'platform');
        $this->client->request('GET', '/platform/tenants/'.$this->tenant->id()->value);
        self::assertResponseIsSuccessful();
        self::assertSelectorTextContains('.backup-status', 'checked');

        $tenantAdmin = $this->fixtures->user($this->tenant, 'boss', TenantRole::TenantAdmin);
        $this->fixtures->enableTotp($tenantAdmin, $this->tenant);
        $this->client->loginUser(AuthenticatedAccount::forTenantUser($this->reloadUser($tenantAdmin), $this->tenant->prefix()->value), 'main');
        $this->client->request('GET', '/settings');
        self::assertResponseIsSuccessful();
        self::assertSelectorTextContains('.backup-status', 'Last backup');
    }

    public function testAFailedBackupIsRecordedAndMailedToTheOperator(): void
    {
        $missing = TenantId::generate();
        self::getContainer()->get(BackUpTenantHandler::class)(new BackUpTenant($missing->value));

        $status = self::getContainer()->get(BackupStatus::class)->latest($missing);
        self::assertNotNull($status);
        self::assertFalse($status['ok']);
        self::assertStringContainsString('does not exist', (string) $status['reason']);
        self::assertQueuedEmailCount(1);
        $mail = self::getMailerMessages()[0] ?? null;
        self::assertInstanceOf(Email::class, $mail);
        self::assertSame(['operator@example.test'], array_map(static fn (\Symfony\Component\Mime\Address $a): string => $a->getAddress(), $mail->getTo()));
        self::assertStringContainsString($missing->value, (string) $mail->getTextBody());
    }

    private function reloadAdmin(PlatformAdmin $admin): PlatformAdmin
    {
        $em = self::getContainer()->get(EntityManagerInterface::class);
        $em->clear();
        $managed = $em->find(PlatformAdmin::class, $admin->id());
        self::assertInstanceOf(PlatformAdmin::class, $managed);

        return $managed;
    }

    private function reloadUser(TenantUser $user): TenantUser
    {
        $em = self::getContainer()->get(EntityManagerInterface::class);
        $em->clear();
        $managed = self::getContainer()->get(TenantContext::class)->runAs($this->tenant->id(), static fn (): ?TenantUser => $em->find(TenantUser::class, $user->id()));
        self::assertInstanceOf(TenantUser::class, $managed);

        return $managed;
    }
}
