<?php

declare(strict_types=1);

namespace Keystead\Tests\Functional\Vault;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Identity\Account\TenantRole;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Security\AuthenticatedAccount;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tests\Support\AccountFixtures;
use Keystead\Vault\Http\AccessController;
use Keystead\Vault\Http\SharingController;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\DomCrawler\Crawler;

/**
 * Sharing: name suggestions, who has access and why, "Shared with me".
 */
#[CoversClass(SharingController::class)]
#[CoversClass(AccessController::class)]
#[Group('database')]
final class SharingTest extends WebTestCase
{
    private KernelBrowser $client;
    private AccountFixtures $fixtures;
    private Tenant $tenant;

    protected function setUp(): void
    {
        $this->client = self::createClient([], ['HTTP_ACCEPT_LANGUAGE' => 'en']);
        $this->fixtures = new AccountFixtures(self::getContainer());
        $this->tenant = $this->fixtures->tenant('SHARING');
        self::getContainer()->get('cache.rate_limiter')->clear();
    }

    protected function tearDown(): void
    {
        $this->fixtures->cleanUp();
        parent::tearDown();
    }

    public function testShareAFolderAndSeeWhoHasAccessAndWhy(): void
    {
        $admin = $this->fixtures->user($this->tenant, 'chief', TenantRole::TenantAdmin);
        $this->fixtures->enableTotp($admin, $this->tenant);
        $carol = $this->fixtures->user($this->tenant, 'carol');
        $this->signIn($admin);

        $this->client->request('GET', '/vault/principals?q=ca');
        self::assertResponseHeaderSame('Cache-Control', 'no-store, private');
        $json = json_decode((string) $this->client->getResponse()->getContent(), true);
        self::assertIsArray($json);
        self::assertSame([['value' => 'carol', 'label' => 'John Doe (carol)']], $json['suggestions'] ?? null);
        $this->client->request('GET', '/vault/principals?q=c');
        self::assertSame('{"suggestions":[]}', $this->client->getResponse()->getContent(), 'too short');

        // A shared folder with a subfolder; carol reads the top folder, is denied below.
        $top = $this->folder($this->personalFolderUrl(), '#new-top-folder', 'Operations');
        $sub = $this->folder($top, '#new-folder', 'Secrets');
        $this->rule($top.'/access', 'carol', 'read');
        $this->rule($sub.'/access', 'carol', 'deny');

        $crawler = $this->client->request('GET', $sub.'/access');
        self::assertSame('read', $crawler->filter('input[name=level][checked]')->attr('value'), 'radio buttons, read by default');
        $rows = $crawler->filter('table.effective tbody tr')->each(static fn (Crawler $tr): array => $tr->filter('td')->each(static fn (Crawler $td): string => trim($td->text())));
        self::assertContains(['User: carol', 'Deny', 'here', 'counts'], $rows);
        self::assertContains(['User: carol', 'Read', '"Operations" above', 'overridden by a nearer rule'], $rows);

        // carol sees Operations under "Shared with me", not the denied subfolder.
        $this->signIn($carol);
        $crawler = $this->client->request('GET', '/vault/shared');
        self::assertResponseIsSuccessful();
        self::assertSame(['Operations'], $crawler->filter('table.shared a')->each(static fn (Crawler $a): string => $a->text()));
        self::assertSelectorTextContains('table.shared', 'you');
        $this->client->request('GET', $sub.'/access');
        self::assertResponseStatusCodeSame(404, 'denied: not even visible');
    }

    public function testNothingSharedYet(): void
    {
        $this->signIn($this->fixtures->user($this->tenant, 'dave'));
        $this->client->request('GET', '/vault/shared');
        self::assertSelectorTextContains('main', 'Nothing has been shared with you yet');
    }

    private function folder(string $parentUrl, string $field, string $name): string
    {
        $crawler = $this->client->request('GET', $parentUrl);
        $form = $crawler->filter($field)->closest('form');
        self::assertNotNull($form, $field);
        $this->client->submit($form->form(['name' => $name]));
        self::assertResponseStatusCodeSame(303);
        $this->client->followRedirect();

        return $this->client->getRequest()->getPathInfo();
    }

    private function rule(string $accessUrl, string $user, string $level): void
    {
        $crawler = $this->client->request('GET', $accessUrl);
        $this->client->submit($crawler->selectButton('Save rule')->form(['principal' => $user, 'level' => $level]));
        self::assertResponseRedirects($accessUrl);
    }

    private function personalFolderUrl(): string
    {
        $this->client->request('GET', '/vault');

        return (string) $this->client->getResponse()->headers->get('Location');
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
