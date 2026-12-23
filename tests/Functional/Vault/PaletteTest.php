<?php

declare(strict_types=1);

namespace Keystead\Tests\Functional\Vault;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Security\AuthenticatedAccount;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tests\Support\AccountFixtures;
use Keystead\Vault\Http\FolderController;
use Keystead\Vault\Http\PaletteController;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;

/**
 * The command palette's matches: the same permission filter as search.
 */
#[CoversClass(PaletteController::class)]
#[CoversClass(FolderController::class)]
#[Group('database')]
final class PaletteTest extends WebTestCase
{
    private KernelBrowser $client;
    private AccountFixtures $fixtures;
    private Tenant $tenant;

    protected function setUp(): void
    {
        $this->client = self::createClient([], ['HTTP_ACCEPT_LANGUAGE' => 'en']);
        $this->fixtures = new AccountFixtures(self::getContainer());
        $this->tenant = $this->fixtures->tenant('PALETTE');
        self::getContainer()->get('cache.rate_limiter')->clear();
    }

    protected function tearDown(): void
    {
        $this->fixtures->cleanUp();
        parent::tearDown();
    }

    public function testMatchesOnlyWhatTheUserMaySee(): void
    {
        $alice = $this->fixtures->user($this->tenant, 'alice');
        $this->signIn($alice);
        $this->client->request('GET', '/vault/start/login');
        $crawler = $this->client->followRedirect();
        self::assertSelectorExists('form.item-form');
        $this->client->submit($crawler->selectButton('Save')->form(['title' => 'Backup server', 'username' => 'root', 'password' => 'Some-Password-123!']));
        self::assertResponseStatusCodeSame(303);

        $this->client->request('GET', '/vault/palette?q=backup');
        self::assertResponseHeaderSame('Cache-Control', 'no-store, private');
        $json = json_decode((string) $this->client->getResponse()->getContent(), true);
        self::assertIsArray($json);
        $items = $json['items'] ?? null;
        self::assertIsArray($items);
        self::assertCount(1, $items);
        $hit = $items[0] ?? null;
        self::assertIsArray($hit);
        self::assertSame('Backup server', $hit['title'] ?? null);
        self::assertSame('root', $hit['detail'] ?? null);
        $url = $hit['url'] ?? null;
        self::assertIsString($url);
        self::assertMatchesRegularExpression('#^/vault/items/[0-9a-f-]{36}$#', $url);
        self::assertStringNotContainsString('Some-Password', (string) $this->client->getResponse()->getContent());

        $this->signIn($this->fixtures->user($this->tenant, 'bob'));
        $this->client->request('GET', '/vault/palette?q=backup');
        self::assertSame('{"items":[],"folders":[]}', $this->client->getResponse()->getContent(), 'Bob sees nothing of Alice');
        $this->client->request('GET', '/vault/palette?q=b');
        self::assertSame('{"items":[],"folders":[]}', $this->client->getResponse()->getContent(), 'too short');
        $this->client->request('GET', '/vault/palette?q[]=x');
        self::assertResponseIsSuccessful();

        $crawler = $this->client->request('GET', '/vault');
        $crawler = $this->client->followRedirect();
        $actions = json_decode((string) $crawler->filter('[data-palette-actions-value]')->attr('data-palette-actions-value'), true);
        self::assertIsArray($actions);
        $labels = array_column($actions, 'label');
        self::assertContains('New login', $labels);
        self::assertNotContains('Administration', $labels, 'no administration commands for users');
    }

    private function signIn(TenantUser $user): void
    {
        $em = self::getContainer()->get(EntityManagerInterface::class);
        $em->clear();
        $managed = self::getContainer()->get(TenantContext::class)->runAs($this->tenant->id(), static fn (): ?TenantUser => $em->find(TenantUser::class, $user->id()));
        self::assertInstanceOf(TenantUser::class, $managed);
        $this->client->loginUser(AuthenticatedAccount::forTenantUser($managed, $this->tenant->prefix()->value), 'main');
    }
}
