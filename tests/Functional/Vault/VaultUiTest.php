<?php

declare(strict_types=1);

namespace Keystead\Tests\Functional\Vault;

use Doctrine\DBAL\Connection;
use Doctrine\ORM\EntityManagerInterface;
use Keystead\Identity\Account\TenantRole;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Security\AuthenticatedAccount;
use Keystead\Shared\Http\HomeController;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\AdminVisibility;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tenancy\Messenger\TenantStamp;
use Keystead\Tenancy\TenantDataEraser;
use Keystead\Tenancy\TenantLifecycle;
use Keystead\Tenancy\TenantRepository;
use Keystead\Tests\Support\AccountFixtures;
use Keystead\Vault\Browse\VaultBrowser;
use Keystead\Vault\Http\AccessController;
use Keystead\Vault\Http\FolderController;
use Keystead\Vault\Http\GeneratorController;
use Keystead\Vault\Http\ItemController;
use Keystead\Vault\Http\ItemForm;
use Keystead\Vault\Http\VaultHttp;
use Keystead\Vault\Message\ResealVault;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\DomCrawler\Crawler;
use Symfony\Component\Messenger\MessageBusInterface;
use Symfony\Component\Messenger\Stamp\ReceivedStamp;
use Symfony\Component\Messenger\Transport\InMemory\InMemoryTransport;

/**
 * The vault pages end to end: browsing, items, secrets, history, access
 * rules and the generator, in both languages where it matters.
 */
#[CoversClass(FolderController::class)]
#[CoversClass(ItemController::class)]
#[CoversClass(AccessController::class)]
#[CoversClass(GeneratorController::class)]
#[CoversClass(VaultHttp::class)]
#[CoversClass(ItemForm::class)]
#[CoversClass(VaultBrowser::class)]
#[CoversClass(HomeController::class)]
#[CoversClass(\Keystead\Vault\Http\SearchController::class)]
#[CoversClass(\Keystead\Vault\Search\VaultSearch::class)]
#[Group('database')]
final class VaultUiTest extends WebTestCase
{
    private const string SECRET = 'S3cret-Value-For-UI-Test!';

    private KernelBrowser $client;
    private AccountFixtures $fixtures;
    private Tenant $tenant;

    protected function setUp(): void
    {
        $this->client = self::createClient([], ['HTTP_ACCEPT_LANGUAGE' => 'en']);
        $this->fixtures = new AccountFixtures(self::getContainer());
        $this->tenant = $this->fixtures->tenant('VAULTUI');
    }

    protected function tearDown(): void
    {
        \Keystead\Tests\Support\FakeScanner::$outcome = null;
        // Explicit erase first: MySQL skips some cascades (ADR 0013).
        self::getContainer()->get(TenantDataEraser::class)->erase($this->tenant->id());
        $this->fixtures->cleanUp();
        parent::tearDown();
    }

    public function testSignedInUsersLandInTheirPersonalFolder(): void
    {
        $this->client->request('GET', '/vault');
        self::assertResponseRedirects('/login');

        $this->signIn($this->fixtures->user($this->tenant, 'alice'));
        $this->client->request('GET', '/');
        self::assertResponseRedirects('/vault');
        $this->client->followRedirect();
        self::assertMatchesRegularExpression('#^/vault/folders/[0-9a-f-]{36}$#', (string) $this->client->getResponse()->headers->get('Location'));
        $crawler = $this->client->followRedirect();

        self::assertSelectorTextContains('h1', 'My items');
        self::assertResponseHeaderSame('Cache-Control', 'no-store, private');
        self::assertSame('no-cache', $crawler->filter('meta[name="turbo-cache-control"]')->attr('content'));
        self::assertSame('false', $crawler->filter('meta[name="turbo-prefetch"]')->attr('content'), 'no prefetch: the edit page reveals secrets');
        self::assertSelectorTextContains('.site-header', 'Signed in as');

        $this->client->request('GET', $this->client->getRequest()->getPathInfo(), server: ['HTTP_ACCEPT_LANGUAGE' => 'de']);
        self::assertSelectorTextContains('h1', 'Meine Einträge');
        self::assertSelectorTextContains('.site-header', 'Passwortgenerator');
    }

    public function testFirstStepsUntilDoneOrDismissed(): void
    {
        $this->signIn($this->fixtures->user($this->tenant, 'newbie'));
        $folderUrl = $this->personalFolderUrl();
        $crawler = $this->client->request('GET', $folderUrl);
        self::assertSelectorTextContains('.onboarding h2', 'First steps');
        self::assertSame(['open', 'open', 'open'], $crawler->filter('.onboarding-steps li')->each(static fn (Crawler $li): string => (string) $li->attr('class')));

        $this->createLogin('My first entry');
        $crawler = $this->client->request('GET', $folderUrl);
        self::assertSame('done', $crawler->filter('.onboarding-steps li')->eq(2)->attr('class'));

        $this->client->submit($crawler->selectButton('Hide this list')->form());
        self::assertResponseRedirects('/vault');
        $this->client->request('GET', $folderUrl);
        self::assertSelectorNotExists('.onboarding');

        // Administrators (who must have a second factor) see their own steps too.
        $chief = $this->fixtures->user($this->tenant, 'chief', TenantRole::TenantAdmin);
        $this->fixtures->enableTotp($chief, $this->tenant);
        $this->signIn($chief);
        $crawler = $this->client->request('GET', $this->personalFolderUrl());
        self::assertSame(['done', 'open', 'open', 'done', 'open'], $crawler->filter('.onboarding-steps li')->each(static fn (Crawler $li): string => (string) $li->attr('class')), 'second factor set, other users exist');
    }

    public function testCreateRevealEditAndDeleteALogin(): void
    {
        $this->signIn($this->fixtures->user($this->tenant, 'alice'));
        $folderUrl = $this->personalFolderUrl();
        $crawler = $this->client->request('GET', $folderUrl);
        $crawler = $this->client->click($crawler->selectLink('New login')->link());
        $this->client->submit($crawler->selectButton('Save')->form([
            'title' => 'Mail server',
            'username' => 'postmaster',
            'password' => self::SECRET,
            'url' => 'https://mail.example.com',
            'tags' => 'mail, infra, Mail',
            'notes' => "line 1\r\nline 2",
        ]));
        self::assertResponseStatusCodeSame(303);
        $crawler = $this->client->followRedirect();
        $itemUrl = $this->client->getRequest()->getPathInfo();

        self::assertSelectorTextContains('h1', 'Mail server');
        self::assertSelectorTextContains('.flash-success', 'Item created.');
        self::assertStringNotContainsString(self::SECRET, (string) $this->client->getResponse()->getContent(), 'secrets stay hidden until revealed');
        self::assertSame('https://mail.example.com', $crawler->filter('.details a')->attr('href'));
        self::assertSame('noopener noreferrer', $crawler->filter('.details a')->attr('rel'));
        // Duplicate tags (case-insensitive) collapse into one.
        self::assertSame(['Mail', 'infra'], $crawler->filter('.details .tag')->each(static fn (Crawler $tag): string => $tag->text()));

        $crawler = $this->client->submit($crawler->selectButton('Show secrets')->form());
        self::assertResponseIsSuccessful();
        self::assertResponseHeaderSame('Cache-Control', 'no-store, private');
        self::assertSame(self::SECRET, $crawler->filter('turbo-frame#secrets input#secrets-password')->attr('value'));
        self::assertSame("line 1\nline 2", $crawler->filter('turbo-frame#secrets textarea#secrets-notes')->text(normalizeWhitespace: false));
        self::assertContains('item.secrets_revealed', $this->auditActions());

        // Changing only the metadata writes no new version.
        $crawler = $this->client->request('GET', $itemUrl.'/edit');
        $form = $crawler->selectButton('Save')->form();
        self::assertSame(self::SECRET, $form->getValues()['password'] ?? null, 'the edit form shows the current secrets');
        $this->client->submit($form, ['title' => 'Mail server (prod)']);
        self::assertResponseStatusCodeSame(303);
        self::assertSame(1, $this->currentVersion('Mail server (prod)'));

        $crawler = $this->client->request('GET', $itemUrl.'/edit');
        $this->client->submit($crawler->selectButton('Save')->form(), ['password' => 'a new password']);
        self::assertSame(2, $this->currentVersion('Mail server (prod)'));

        $crawler = $this->client->request('GET', $itemUrl.'/history');
        self::assertCount(2, $crawler->filter('ol.history > li'));
        $crawler = $this->client->submit($crawler->filter('turbo-frame#secrets-v1')->selectButton('Show secrets')->form());
        self::assertSame(self::SECRET, $crawler->filter('turbo-frame#secrets-v1 input#secrets-v1-password')->attr('value'), 'old versions stay readable');

        $crawler = $this->client->request('GET', $itemUrl);
        $this->client->submit($crawler->selectButton('Delete')->form());
        self::assertResponseRedirects($folderUrl);
        $this->client->request('GET', $itemUrl);
        self::assertResponseStatusCodeSame(404);
    }

    public function testRestoreFavouritesAndRecentlyUsed(): void
    {
        $this->signIn($this->fixtures->user($this->tenant, 'alice'));
        $itemUrl = $this->createLogin('Router');
        $crawler = $this->client->request('GET', $itemUrl.'/edit');
        $this->client->submit($crawler->selectButton('Save')->form(), ['password' => 'second password']);

        $crawler = $this->client->request('GET', $itemUrl.'/history');
        self::assertCount(1, $crawler->filter('form[action$="/restore"]'), 'only earlier versions can be restored');
        $this->client->submit($crawler->selectButton('Restore version 1')->form());
        self::assertResponseRedirects($itemUrl);
        $crawler = $this->client->followRedirect();
        self::assertSelectorTextContains('.flash-success', 'current version again');
        self::assertSame(3, $this->currentVersion('Router'));
        $crawler = $this->client->submit($crawler->selectButton('Show secrets')->form());
        self::assertSame(self::SECRET, $crawler->filter('#secrets-password')->attr('value'));

        // Revealed: listed as recently used; starred: listed as favourite.
        $crawler = $this->client->request('GET', $itemUrl);
        $this->client->submit($crawler->selectButton('Add to favourites')->form());
        self::assertResponseRedirects($itemUrl);
        $crawler = $this->client->followRedirect();
        self::assertSame('true', $crawler->selectButton('Remove from favourites')->attr('aria-pressed'));
        $crawler = $this->client->request('GET', $this->personalFolderUrl());
        self::assertSame(['Router'], $crawler->filter('.vault-sidebar .item-list')->first()->filter('a')->each(static fn (Crawler $a): string => $a->text()));
        self::assertSelectorTextContains('.vault-sidebar', 'Recently used');
        self::assertContains('item.version_restored', $this->auditActions());
    }

    public function testAttachmentsAreScannedForMalware(): void
    {
        $this->signIn($this->fixtures->user($this->tenant, 'scanned'));
        $itemUrl = $this->createLogin('Scanned files');
        $connection = self::getContainer()->get(Connection::class);
        $attach = function (string $content) use ($itemUrl): void {
            $file = (string) tempnam(sys_get_temp_dir(), 'keystead-scan-');
            file_put_contents($file, $content);
            $form = $this->client->request('GET', $itemUrl)->filter('form[action$="/attachments"]')->form();
            $field = $form['file'];
            self::assertInstanceOf(\Symfony\Component\DomCrawler\Field\FileFormField::class, $field);
            $field->upload($file);
            $this->client->submit($form);
            @unlink($file);
            self::assertResponseRedirects($itemUrl);
            $this->client->followRedirect();
        };

        // A finding refuses the file and is audited with the signature name.
        \Keystead\Tests\Support\FakeScanner::$outcome = 'clean';
        $attach('X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*');
        self::assertSelectorTextContains('.flash-error', 'malware scanner found something');
        self::assertEquals(1, $connection->fetchOne("SELECT COUNT(*) FROM audit_events WHERE tenant_id = ? AND action = 'item.attachment_rejected' AND context LIKE '%Eicar-Test-Signature%'", [$this->tenant->id()->value]));
        $attach('a harmless note');
        self::assertSelectorTextContains('.flash-success', 'attached');
        self::assertEquals(['clean'], $connection->fetchFirstColumn('SELECT scan_status FROM item_attachments WHERE tenant_id = ?', [$this->tenant->id()->value]));

        // Scanner down: refused by default, attached and marked when the tenant accepts it.
        \Keystead\Tests\Support\FakeScanner::$outcome = 'unavailable';
        $attach('while the scanner is down');
        self::assertSelectorTextContains('.flash-error', 'cannot be reached');
        $connection->executeStatement('UPDATE tenants SET accept_unscanned = ? WHERE id = ?', [true, $this->tenant->id()->value], [\Doctrine\DBAL\ParameterType::BOOLEAN]);
        $attach('while the scanner is down');
        self::assertSelectorTextContains('.flash-success', 'attached');
        self::assertSelectorTextContains('.attachments', 'not checked for malware');
    }

    public function testAttachUploadDownloadAndDelete(): void
    {
        $this->signIn($this->fixtures->user($this->tenant, 'alice'));
        $itemUrl = $this->createLogin('With a key file');
        $file = tempnam(sys_get_temp_dir(), 'keystead-upload-');
        self::assertIsString($file);
        file_put_contents($file, "-----BEGIN KEY-----\nsecret\n-----END KEY-----\n");

        $crawler = $this->client->request('GET', $itemUrl);
        self::assertSelectorTextContains('#attachments + p', 'No attachments.');
        $form = $crawler->filter('form[action$="/attachments"]')->form();
        $field = $form['file'];
        self::assertInstanceOf(\Symfony\Component\DomCrawler\Field\FileFormField::class, $field);
        $field->upload($file);
        $this->client->submit($form);
        self::assertResponseRedirects($itemUrl);
        $crawler = $this->client->followRedirect();
        self::assertSelectorTextContains('.flash-success', 'attached');
        $name = basename($file);
        self::assertSame($name, $crawler->filter('.attachments .attachment-name')->text());

        $this->client->submit($crawler->filter('.attachments form[action$="/download"]')->form());
        self::assertResponseIsSuccessful();
        self::assertResponseHeaderSame('Content-Type', 'application/octet-stream');
        self::assertStringStartsWith('attachment; filename=', (string) $this->client->getResponse()->headers->get('Content-Disposition'));
        self::assertResponseHeaderSame('Cache-Control', 'no-store, private');
        self::assertSame("-----BEGIN KEY-----\nsecret\n-----END KEY-----\n", $this->client->getInternalResponse()->getContent());

        // Without a valid token nothing is downloaded or deleted.
        $download = $crawler->filter('.attachments form[action$="/download"]')->attr('action');
        $this->client->request('POST', (string) $download, ['_csrf_token' => 'forged']);
        self::assertResponseRedirects($itemUrl);

        $crawler = $this->client->request('GET', $itemUrl);
        $this->client->submit($crawler->filter('.attachments form[action$="/delete"]')->form());
        $this->client->followRedirect();
        self::assertSelectorTextContains('.flash-success', 'deleted');
        self::assertSelectorTextContains('#attachments + p', 'No attachments.');
        unlink($file);

        // Too large for the test limit (4096 bytes).
        $big = tempnam(sys_get_temp_dir(), 'keystead-upload-');
        self::assertIsString($big);
        file_put_contents($big, str_repeat('x', 5000));
        $form = $this->client->request('GET', $itemUrl)->filter('form[action$="/attachments"]')->form();
        $field = $form['file'];
        self::assertInstanceOf(\Symfony\Component\DomCrawler\Field\FileFormField::class, $field);
        $field->upload($big);
        $this->client->submit($form);
        $this->client->followRedirect();
        self::assertSelectorTextContains('.flash-error', 'too large');
        unlink($big);
    }

    public function testInvalidInputIsRefusedWithTheValuesKept(): void
    {
        $this->signIn($this->fixtures->user($this->tenant, 'alice'));
        $crawler = $this->client->request('GET', $this->personalFolderUrl());
        $crawler = $this->client->click($crawler->selectLink('New login')->link());
        $crawler = $this->client->submit($crawler->selectButton('Save')->form(['title' => '', 'url' => 'javascript:alert(1)', 'password' => self::SECRET, 'username' => 'kept']));

        self::assertResponseStatusCodeSame(422);
        self::assertSelectorTextContains('#title-error', 'Enter a title');
        self::assertSelectorTextContains('#url-error', 'starts with a scheme');
        self::assertSame('true', $crawler->filter('#url')->attr('aria-invalid'));
        self::assertSame('kept', $crawler->filter('#username')->attr('value'));
        self::assertSame(0, $this->itemCount());
    }

    public function testStateChangingRequestsNeedACsrfToken(): void
    {
        $this->signIn($this->fixtures->user($this->tenant, 'alice'));
        $itemUrl = $this->createLogin('Router');

        $crawler = $this->client->request('POST', $itemUrl.'/reveal', ['_csrf_token' => 'forged']);
        self::assertResponseStatusCodeSame(422);
        self::assertSelectorTextContains('.flash-error', 'expired');
        self::assertStringNotContainsString(self::SECRET, (string) $this->client->getResponse()->getContent());
        self::assertCount(0, $crawler->filter('input[type=password]'));

        $this->client->request('POST', '/vault/folders', ['name' => 'Forged', 'parent' => '']);
        self::assertResponseRedirects('/vault');
        $this->client->followRedirect();
        $this->client->followRedirect();
        self::assertSelectorTextContains('.flash-error', 'The form has expired');

        $this->client->request('POST', $itemUrl.'/delete');
        self::assertResponseRedirects($itemUrl);
        $this->client->request('GET', $itemUrl);
        self::assertResponseIsSuccessful();
    }

    public function testAFloodOfChangesIsStopped(): void
    {
        $alice = $this->fixtures->user($this->tenant, 'alice');
        $this->signIn($alice);
        $limiter = self::getContainer()->get('limiter.keystead_vault_write')->create(hash('sha256', $this->tenant->id()->value.'/'.$alice->id()));
        $limiter->consume($limiter->consume(0)->getRemainingTokens());

        $this->client->request('POST', '/vault/folders', ['name' => 'Flood', 'parent' => '']);
        self::assertResponseStatusCodeSame(429);
        $this->client->request('GET', '/vault');
        $this->client->followRedirect();
        self::assertResponseIsSuccessful('reading goes on');
    }

    public function testOtherUsersCannotSeePersonalItems(): void
    {
        $alice = $this->fixtures->user($this->tenant, 'alice');
        $bob = $this->fixtures->user($this->tenant, 'bob');
        $this->signIn($alice);
        $folderUrl = $this->personalFolderUrl();
        $itemUrl = $this->createLogin('Alice only');

        $this->signIn($bob);
        foreach ([$folderUrl, $folderUrl.'/access', $folderUrl.'/items/new/login', $itemUrl, $itemUrl.'/edit', $itemUrl.'/history', $itemUrl.'/access'] as $url) {
            $this->client->request('GET', $url);
            self::assertResponseStatusCodeSame(404, $url);
        }
        $this->client->request('POST', $itemUrl.'/reveal', ['_csrf_token' => 'x']);
        self::assertResponseStatusCodeSame(404);
        $this->client->request('GET', '/vault/items/not-a-uuid');
        self::assertResponseStatusCodeSame(404);
        $crawler = $this->client->request('GET', $this->personalFolderUrl());
        self::assertStringNotContainsString('Alice only', $crawler->text());
    }

    public function testSharedFolderWithAccessRules(): void
    {
        $alice = $this->fixtures->user($this->tenant, 'alice', TenantRole::Manager);
        $bob = $this->fixtures->user($this->tenant, 'bob');
        $carol = $this->fixtures->user($this->tenant, 'carol', TenantRole::ReadOnly);
        $this->signIn($alice);

        $teamUrl = $this->createSharedFolder('Team');
        self::assertSelectorTextContains('h1', 'Team');
        $itemUrl = $this->createLogin('Firewall', $teamUrl);

        $accessUrl = $teamUrl.'/access';
        $crawler = $this->client->request('GET', $accessUrl);
        self::assertResponseIsSuccessful();
        self::assertSelectorTextContains('table.rules', 'alice');

        $this->client->submit($crawler->selectButton('Save rule')->form(['principal' => 'nobody']));
        self::assertResponseStatusCodeSame(422);
        self::assertSelectorTextContains('.flash-error', 'There is no user or group');

        $this->setRule($accessUrl, 'bob', 'write');
        $this->setRule($accessUrl, 'carol', 'write');

        // The only manager cannot remove herself.
        $crawler = $this->client->request('GET', $accessUrl);
        $row = $crawler->filter('table.rules tbody tr')->reduce(static fn (Crawler $tr): bool => str_contains($tr->text(), 'alice'));
        $this->client->submit($row->selectButton('Change')->form(['level' => 'remove']));
        self::assertResponseStatusCodeSame(422);
        self::assertSelectorTextContains('.flash-error', 'keeps at least one rule with manage');

        $this->signIn($bob);
        $crawler = $this->client->request('GET', $this->personalFolderUrl());
        $crawler = $this->client->click($crawler->filter('.vault-sidebar')->selectLink('Team')->link());
        $crawler = $this->client->click($crawler->selectLink('Firewall')->link());
        self::assertCount(1, $crawler->selectLink('Edit'));
        self::assertCount(0, $crawler->selectLink('Access'), 'write does not manage');
        self::assertCount(0, $crawler->selectButton('Delete'));
        $crawler = $this->client->submit($crawler->selectButton('Show secrets')->form());
        self::assertSame(self::SECRET, $crawler->filter('#secrets-password')->attr('value'));
        $this->client->request('GET', $accessUrl);
        self::assertResponseStatusCodeSame(403);

        $this->signIn($carol);
        $crawler = $this->client->request('GET', $itemUrl);
        self::assertResponseIsSuccessful();
        self::assertCount(0, $crawler->selectLink('Edit'), 'read-only users cannot edit');
        $this->client->request('GET', $itemUrl.'/edit');
        self::assertResponseStatusCodeSame(403);
    }

    public function testDenyAboveAndAllowBelowStillLeadsToTheItem(): void
    {
        $alice = $this->fixtures->user($this->tenant, 'alice', TenantRole::Manager);
        $bob = $this->fixtures->user($this->tenant, 'bob');
        $this->signIn($alice);
        $teamUrl = $this->createSharedFolder('Team');
        $crawler = $this->client->request('GET', $teamUrl);
        $this->client->submit($this->formOf($crawler, '#new-folder', ['name' => 'Servers']));
        $this->client->followRedirect();
        $serversUrl = $this->client->getRequest()->getPathInfo();
        $this->createLogin('Hidden in Team', $teamUrl);
        $this->createLogin('Visible in Servers', $serversUrl);
        $this->setRule($teamUrl.'/access', 'bob', 'deny');
        $this->setRule($serversUrl.'/access', 'bob', 'read');

        $this->signIn($bob);
        $crawler = $this->client->request('GET', $teamUrl);
        self::assertResponseIsSuccessful();
        self::assertStringNotContainsString('Hidden in Team', $crawler->text());
        $crawler = $this->client->click($crawler->filter('.vault-main')->selectLink('Servers')->link());
        self::assertStringContainsString('Visible in Servers', $crawler->text());
    }

    public function testTheSidebarShowsTheFolderTreesAlsoOnItemPages(): void
    {
        $alice = $this->fixtures->user($this->tenant, 'alice', TenantRole::Manager);
        $this->signIn($alice);
        $personalUrl = $this->personalFolderUrl();
        $crawler = $this->client->request('GET', $personalUrl);
        $this->client->submit($this->formOf($crawler, '#new-folder', ['name' => 'Private']));
        $teamUrl = $this->createSharedFolder('Team');
        $crawler = $this->client->request('GET', $teamUrl);
        $this->client->submit($this->formOf($crawler, '#new-folder', ['name' => 'Servers']));
        $this->client->followRedirect();
        $serversUrl = $this->client->getRequest()->getPathInfo();
        $itemUrl = $this->createLogin('Firewall', $serversUrl);

        foreach ([$itemUrl, $itemUrl.'/history', $itemUrl.'/access', $serversUrl.'/items/new/note'] as $url) {
            $crawler = $this->client->request('GET', $url);
            self::assertResponseIsSuccessful($url);
            $boxes = $crawler->filter('.vault-sidebar .vault-box h2')->each(static fn (Crawler $h): string => $h->text());
            self::assertSame(['Recently used', 'My folders', 'Shared folders'], $boxes, $url);
            $current = $crawler->filter('#sidebar-shared')->closest('section')?->filter('a[aria-current]');
            self::assertNotNull($current);
            self::assertSame(['Servers'], $current->each(static fn (Crawler $a): string => $a->text()), $url);
            self::assertSame('location', $current->attr('aria-current'));
            // The path to the item's folder is open; the personal tree is closed.
            $team = $crawler->filter('.vault-sidebar button[aria-controls="tree-'.basename($teamUrl).'"]');
            self::assertSame('true', $team->attr('aria-expanded'), $url);
            self::assertNull($crawler->filter('#tree-'.basename($teamUrl))->attr('hidden'));
            self::assertNotNull($crawler->filter('#tree-'.basename($personalUrl))->attr('hidden'));
            self::assertStringContainsString('Private', $crawler->filter('#tree-'.basename($personalUrl))->text());
        }

        // Switch folders straight from the item page.
        $crawler = $this->client->request('GET', $itemUrl);
        $crawler = $this->client->click($crawler->filter('.vault-sidebar')->selectLink('Private')->link());
        self::assertSelectorTextContains('h1', 'Private');
        self::assertSame('page', $crawler->filter('.vault-sidebar a[aria-current]')->attr('aria-current'));

        // German labels.
        $this->client->setServerParameter('HTTP_ACCEPT_LANGUAGE', 'de');
        $crawler = $this->client->request('GET', $itemUrl);
        self::assertSame(['Zuletzt verwendet', 'Meine Ordner', 'Geteilte Ordner'], $crawler->filter('.vault-sidebar .vault-box h2')->each(static fn (Crawler $h): string => $h->text()));
        self::assertSelectorExists('.vault-sidebar button[aria-controls] .visually-hidden:contains("Unterordner von Team")');
    }

    public function testTheSidebarNamesOnlyFoldersTheUserMaySee(): void
    {
        $alice = $this->fixtures->user($this->tenant, 'alice', TenantRole::Manager);
        $bob = $this->fixtures->user($this->tenant, 'bob');
        $this->signIn($alice);
        $crawler = $this->client->request('GET', $this->personalFolderUrl());
        $this->client->submit($this->formOf($crawler, '#new-folder', ['name' => 'Alice private']));
        $teamUrl = $this->createSharedFolder('Team');
        $crawler = $this->client->request('GET', $teamUrl);
        $this->client->submit($this->formOf($crawler, '#new-folder', ['name' => 'Servers']));
        $this->client->followRedirect();
        $serversUrl = $this->client->getRequest()->getPathInfo();
        $crawler = $this->client->request('GET', $teamUrl);
        $this->client->submit($this->formOf($crawler, '#new-folder', ['name' => 'Payroll']));
        $this->createSharedFolder('Board');
        $this->setRule($teamUrl.'/access', 'bob', 'deny');
        $this->setRule($serversUrl.'/access', 'bob', 'read');

        $this->signIn($bob);
        $crawler = $this->client->request('GET', $this->personalFolderUrl());
        $sidebar = $crawler->filter('.vault-sidebar')->text();
        self::assertStringContainsString('Team', $sidebar, 'leads to Servers');
        self::assertStringContainsString('Servers', $sidebar);
        self::assertStringNotContainsString('Payroll', $sidebar);
        self::assertStringNotContainsString('Board', $sidebar);
        self::assertStringNotContainsString('Alice private', $sidebar);
    }

    public function testAdministratorVisibilityShowsPersonalFoldersOfUsers(): void
    {
        $root = $this->fixtures->user($this->tenant, 'root', TenantRole::TenantAdmin);
        $this->fixtures->enableTotp($root, $this->tenant);
        $alice = $this->fixtures->user($this->tenant, 'alice');
        $this->signIn($alice);
        $itemUrl = $this->createLogin('Alice private');

        $this->signIn($root);
        $this->client->request('GET', $itemUrl);
        self::assertResponseStatusCodeSame(404);

        $this->changeAdminVisibility(AdminVisibility::Allow);
        $crawler = $this->client->request('GET', $this->personalFolderUrl());
        self::assertSelectorTextContains('.vault-sidebar', 'Personal items of alice');
        $crawler = $this->client->click($crawler->selectLink('Personal items of alice')->link());
        $crawler = $this->client->click($crawler->selectLink('Alice private')->link());
        self::assertCount(0, $crawler->selectLink('Edit'), 'administrators only read');
        $crawler = $this->client->submit($crawler->selectButton('Show secrets')->form());
        self::assertSame(self::SECRET, $crawler->filter('#secrets-password')->attr('value'));

        $this->changeAdminVisibility(AdminVisibility::Deny);
        $crawler = $this->client->request('GET', $this->personalFolderUrl());
        self::assertStringNotContainsString('Personal items of alice', $crawler->text());
        $this->client->request('GET', $itemUrl);
        self::assertResponseStatusCodeSame(404);
    }

    public function testConcurrentEditIsDetected(): void
    {
        $this->signIn($this->fixtures->user($this->tenant, 'alice'));
        $itemUrl = $this->createLogin('Switch');
        $stale = $this->client->request('GET', $itemUrl.'/edit')->selectButton('Save')->form();

        $crawler = $this->client->request('GET', $itemUrl.'/edit');
        $this->client->submit($crawler->selectButton('Save')->form(), ['password' => 'first change']);
        self::assertResponseStatusCodeSame(303);

        $this->client->submit($stale, ['password' => 'second change']);
        self::assertResponseStatusCodeSame(422);
        self::assertSelectorTextContains('.flash-error', 'changed this item in the meantime');
        self::assertSame(2, $this->currentVersion('Switch'));
    }

    public function testFieldsOfEarlierImportsBecomeCustomFields(): void
    {
        $alice = $this->fixtures->user($this->tenant, 'alice');
        $this->signIn($alice);
        $itemUrl = $this->createLogin('With extra field');
        $itemId = basename($itemUrl);
        // A field the form does not know (as an import or the CLI could add).
        self::getContainer()->get(TenantContext::class)->runAs($this->tenant->id(), static function () use ($itemId, $alice): void {
            $em = self::getContainer()->get(EntityManagerInterface::class);
            $item = $em->find(\Keystead\Vault\Domain\Item::class, $itemId);
            $user = $em->find(TenantUser::class, $alice->id());
            self::assertNotNull($item);
            self::assertNotNull($user);
            self::getContainer()->get(\Keystead\Vault\Vault::class)->saveSecrets($item, new \Keystead\Vault\Domain\SecretFields(['password' => self::SECRET, 'totp_seed' => 'JBSWY3DPEHPK3PXP']), $user);
        });

        // Shown as a custom field labelled with its stored name.
        $crawler = $this->client->request('GET', $itemUrl);
        $crawler = $this->client->submit($crawler->selectButton('Show secrets')->form());
        self::assertSame('totp_seed', $crawler->filter('label[for="secrets-custom-1"]')->text());
        self::assertSame('JBSWY3DPEHPK3PXP', $crawler->filter('#secrets-custom-1')->attr('value'));

        $crawler = $this->client->request('GET', $itemUrl.'/edit');
        $form = $crawler->selectButton('Save')->form();
        self::assertSame('totp_seed', $form->getValues()['custom[0][label]'] ?? null);
        $this->client->submit($form, ['password' => 'changed in the form', 'custom[0][label]' => 'Old seed']);
        self::assertResponseStatusCodeSame(303);
        self::assertSame(3, $this->currentVersion('With extra field'));

        $crawler = $this->client->request('GET', $itemUrl);
        $crawler = $this->client->submit($crawler->selectButton('Show secrets')->form());
        self::assertSame('changed in the form', $crawler->filter('#secrets-password')->attr('value'));
        self::assertSame('Old seed', $crawler->filter('label[for="secrets-custom-1"]')->text());
        self::assertSame('JBSWY3DPEHPK3PXP', $crawler->filter('#secrets-custom-1')->attr('value'), 'the value is kept, now as a regular custom field');
        self::assertSame(['custom_1', 'custom_fields', 'password'], $this->fieldNames('With extra field'), 'the old field name is gone');
    }

    public function testTemplatesAndCustomFields(): void
    {
        $this->signIn($this->fixtures->user($this->tenant, 'alice'));
        $crawler = $this->client->request('GET', $this->personalFolderUrl());
        $crawler = $this->client->click($crawler->selectLink('Payment card')->link());
        self::assertSelectorTextContains('h1', 'New item: Payment card');
        self::assertCount(0, $crawler->filter('input#username'), 'cards have no user name');
        $this->client->submit($crawler->selectButton('Save')->form([
            'title' => 'Company card',
            'cardholder' => 'Alice Example',
            'number' => '4111 1111 1111 1111',
            'cvc' => '123',
            'custom[0][label]' => 'Branch',
            'custom[0][value]' => 'Hamburg',
            'custom[1][label]' => 'Hotline PIN',
            'custom[1][value]' => '9876',
        ]));
        self::assertResponseStatusCodeSame(303);
        $crawler = $this->client->followRedirect();
        $itemUrl = $this->client->getRequest()->getPathInfo();
        self::assertSelectorTextContains('h1 .badge', 'Payment card');
        self::assertStringNotContainsString('Alice Example', (string) $this->client->getResponse()->getContent(), 'template fields are secret fields');

        $crawler = $this->client->submit($crawler->selectButton('Show secrets')->form());
        self::assertSame('text', $crawler->filter('#secrets-cardholder')->attr('type'), 'shown unmasked once revealed');
        self::assertSame('Alice Example', $crawler->filter('#secrets-cardholder')->attr('value'));
        self::assertSame('password', $crawler->filter('#secrets-number')->attr('type'));
        self::assertSame('Branch', $crawler->filter('label[for="secrets-custom-1"]')->text());
        self::assertSame('password', $crawler->filter('#secrets-custom-1')->attr('type'), 'custom fields are masked by default');
        self::assertSame('9876', $crawler->filter('#secrets-custom-2')->attr('value'));

        // Custom fields: label required, removal by emptying the row.
        $crawler = $this->client->request('GET', $itemUrl.'/edit');
        $this->client->submit($crawler->selectButton('Save')->form(), ['custom[0][label]' => '']);
        self::assertResponseStatusCodeSame(422);
        self::assertSelectorExists('#custom_0-error');
        $crawler = $this->client->request('GET', $itemUrl.'/edit');
        $this->client->submit($crawler->selectButton('Save')->form(), ['custom[0][label]' => '', 'custom[0][value]' => '']);
        self::assertResponseStatusCodeSame(303);
        self::assertSame(['cardholder', 'custom_1', 'custom_fields', 'cvc', 'number'], $this->fieldNames('Company card'));
    }

    public function testTotpSeedsAreCheckedAndTheCodeIsShownAfterTheReveal(): void
    {
        $this->signIn($this->fixtures->user($this->tenant, 'alice'));
        $crawler = $this->client->request('GET', $this->personalFolderUrl().'/items/new/login');
        $form = $crawler->selectButton('Save')->form(['title' => 'Two-factor site', 'password' => self::SECRET]);
        foreach (['not a seed', 'otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=1', 'otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=4'] as $bad) {
            $this->client->submit($form, ['totp' => $bad]);
            self::assertResponseStatusCodeSame(422, $bad);
            self::assertSelectorExists('#totp-error');
        }
        $seed = 'otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example';
        $this->client->submit($form, ['totp' => '  '.$seed.' ']);
        self::assertResponseStatusCodeSame(303);
        $crawler = $this->client->followRedirect();
        $crawler = $this->client->submit($crawler->selectButton('Show secrets')->form());
        $totp = $crawler->filter('turbo-frame#secrets [data-controller~="totp"]');
        self::assertCount(1, $totp);
        self::assertSame($seed, $totp->attr('data-totp-seed-value'), 'stored trimmed, handed to the browser after the reveal');
        self::assertSame('', $crawler->filter('#secrets-totp')->attr('value'), 'the code is computed in the browser');
    }

    public function testSearchFindsItemsByMetadataOnly(): void
    {
        $this->signIn($this->fixtures->user($this->tenant, 'alice'));
        $folderUrl = $this->personalFolderUrl();
        foreach ([
            ['Mail server', 'postmaster', 'https://mail.example.com', 'infra'],
            ['Router', 'admin', 'https://10.0.0.1', 'net, Büro, ops/lan'],
            ['Printer 50%_off', 'print', '', ''],
        ] as [$title, $username, $url, $tags]) {
            $crawler = $this->client->request('GET', $folderUrl.'/items/new/login');
            $this->client->submit($crawler->selectButton('Save')->form(['title' => $title, 'username' => $username, 'url' => $url, 'tags' => $tags, 'password' => self::SECRET]));
            self::assertResponseStatusCodeSame(303);
        }

        self::assertSame(['Mail server'], $this->search('mail'));
        self::assertSame(['Mail server'], $this->search('POSTMASTER'), 'case-insensitive, user names too');
        self::assertSame(['Router'], $this->search('10.0.0'), 'URLs');
        self::assertSame(['Router'], $this->search('BÜRO'), 'tags, non-ASCII case');
        self::assertSame(['Mail server'], $this->search('mail infra'), 'every word must match');
        self::assertSame([], $this->search('mail router'));
        self::assertSame(['Printer 50%_off'], $this->search('0%_'), 'wildcards match literally');
        self::assertSame([], $this->search('%%'));
        self::assertSame([], $this->search(substr(self::SECRET, 0, 10)), 'secrets are never searched');
        self::assertSame(['Router'], $this->search('ops/lan'), 'slashes in tags (stored escaped in JSON)');
        self::assertSame([], $this->search('","'), 'JSON syntax does not match the tag list');
        self::assertSame([], $this->search('[]'));
        $this->client->request('GET', '/vault/search?q[]=mail');
        self::assertResponseIsSuccessful();

        $this->client->request('GET', '/vault/search?q=m');
        self::assertSelectorTextContains('.flash-error', 'at least 2 characters');
        self::assertResponseHeaderSame('Cache-Control', 'no-store, private');
        $this->client->request('GET', '/vault/search?q=mail', server: ['HTTP_ACCEPT_LANGUAGE' => 'de']);
        self::assertSelectorTextContains('[role=status]', '1 Eintrag gefunden.');
    }

    public function testSearchShowsOnlyWhatTheUserMayRead(): void
    {
        $alice = $this->fixtures->user($this->tenant, 'alice', TenantRole::Manager);
        $bob = $this->fixtures->user($this->tenant, 'bob');
        $this->signIn($alice);
        $teamUrl = $this->createSharedFolder('Team');
        $this->createLogin('Findme shared', $teamUrl);
        $deniedUrl = $this->createLogin('Findme denied', $teamUrl);
        $this->createLogin('Findme private');
        $secretTeamUrl = $this->createSharedFolder('Secret team');
        $crawler = $this->client->request('GET', $secretTeamUrl);
        $this->client->submit($this->formOf($crawler, '#new-folder', ['name' => 'Inner']));
        $this->client->followRedirect();
        $innerUrl = $this->client->getRequest()->getPathInfo();
        $this->createLogin('Findme hidden', $secretTeamUrl);
        $this->createLogin('Findme inner', $innerUrl);
        $this->setRule($teamUrl.'/access', 'bob', 'read');
        $this->setRule($deniedUrl.'/access', 'bob', 'deny');
        $this->setRule($innerUrl.'/access', 'bob', 'read');

        self::assertSame(['Findme denied', 'Findme hidden', 'Findme inner', 'Findme private', 'Findme shared'], $this->search('findme'));
        $this->signIn($bob);
        self::assertSame(['Findme inner', 'Findme shared'], $this->search('findme'));

        // The same answer when the access filter runs on result pages (very large trees).
        $paged = new \Keystead\Vault\Search\VaultSearch(self::getContainer()->get(EntityManagerInterface::class), self::getContainer()->get(\Keystead\Vault\Acl\EffectivePermissions::class), 0);
        $titles = self::getContainer()->get(TenantContext::class)->runAs($this->tenant->id(), static function () use ($paged, $bob): array {
            $user = self::getContainer()->get(EntityManagerInterface::class)->find(TenantUser::class, $bob->id());
            self::assertInstanceOf(TenantUser::class, $user);

            return array_map(static fn (array $hit): string => $hit['item']->metadata()->title, $paged->search($user, 'findme')->hits);
        });
        self::assertSame(['Findme inner', 'Findme shared'], $titles);
    }

    public function testNotesAndTheGenerator(): void
    {
        $this->signIn($this->fixtures->user($this->tenant, 'alice'));
        $crawler = $this->client->request('GET', $this->personalFolderUrl());
        $crawler = $this->client->click($crawler->selectLink('New note')->link());
        self::assertCount(0, $crawler->filter('#password'), 'notes have no password field');
        $this->client->submit($crawler->selectButton('Save')->form(['title' => 'Recovery sheet', 'notes' => self::SECRET]));
        $crawler = $this->client->followRedirect();
        self::assertSelectorTextContains('h1 .badge', 'Note');
        $crawler = $this->client->submit($crawler->selectButton('Show secrets')->form());
        self::assertSame(self::SECRET, $crawler->filter('#secrets-notes')->text());

        $crawler = $this->client->request('GET', '/vault/generator');
        self::assertResponseIsSuccessful();
        self::assertSame('true', $crawler->filter('[data-controller="generator clipboard"]')->attr('data-generator-auto-value'));
        self::assertNull($crawler->filter('#generated')->attr('value'), 'the server never sends a generated password');
        self::assertStringContainsString('%bits%', (string) $crawler->filter('[data-generator-target="strength"]')->attr('data-bits-label'));
    }

    /**
     * @return list<string> the secret field names of the current version of the item with this title
     */
    private function fieldNames(string $title): array
    {
        $names = self::getContainer()->get(Connection::class)->fetchFirstColumn(
            'SELECT f.name FROM item_fields f JOIN item_versions v ON v.id = f.version_id JOIN items i ON i.id = v.item_id AND v.version = i.current_version WHERE i.tenant_id = ? AND i.title = ? ORDER BY f.name',
            [$this->tenant->id()->value, $title],
        );

        return array_values(array_filter($names, \is_string(...)));
    }

    /**
     * @return list<string> titles of the hits
     */
    private function search(string $query): array
    {
        $crawler = $this->client->request('GET', '/vault/search?'.http_build_query(['q' => $query]));
        self::assertResponseIsSuccessful();

        return $crawler->filter('table.items tbody tr td:first-child a')->each(static fn (Crawler $a): string => $a->text());
    }

    private function signIn(TenantUser $user): void
    {
        $em = self::getContainer()->get(EntityManagerInterface::class);
        $em->clear();
        $managed = self::getContainer()->get(TenantContext::class)->runAs($this->tenant->id(), static fn (): ?TenantUser => $em->find(TenantUser::class, $user->id()));
        self::assertInstanceOf(TenantUser::class, $managed);
        $this->client->loginUser(AuthenticatedAccount::forTenantUser($managed, $this->tenant->prefix()->value), 'main');
    }

    /**
     * @param array<string, string> $values
     */
    private function formOf(Crawler $crawler, string $field, array $values): \Symfony\Component\DomCrawler\Form
    {
        $form = $crawler->filter($field)->closest('form');
        self::assertNotNull($form);

        return $form->form($values);
    }

    private function personalFolderUrl(): string
    {
        $this->client->request('GET', '/vault');
        self::assertResponseRedirects();

        return (string) $this->client->getResponse()->headers->get('Location');
    }

    private function createSharedFolder(string $name): string
    {
        $crawler = $this->client->request('GET', $this->personalFolderUrl());
        $this->client->submit($this->formOf($crawler, '#new-top-folder', ['name' => $name]));
        self::assertResponseStatusCodeSame(303);
        $this->client->followRedirect();

        return $this->client->getRequest()->getPathInfo();
    }

    private function createLogin(string $title, ?string $folderUrl = null): string
    {
        $crawler = $this->client->request('GET', ($folderUrl ?? $this->personalFolderUrl()).'/items/new/login');
        self::assertResponseIsSuccessful();
        $this->client->submit($crawler->selectButton('Save')->form(['title' => $title, 'username' => 'admin', 'password' => self::SECRET]));
        self::assertResponseStatusCodeSame(303);
        $this->client->followRedirect();

        return $this->client->getRequest()->getPathInfo();
    }

    private function setRule(string $accessUrl, string $user, string $level): void
    {
        $crawler = $this->client->request('GET', $accessUrl);
        $this->client->submit($crawler->selectButton('Save rule')->form(['principal' => $user, 'level' => $level]));
        self::assertResponseRedirects($accessUrl);
    }

    private function changeAdminVisibility(AdminVisibility $visibility): void
    {
        $tenant = self::getContainer()->get(TenantRepository::class)->findFresh($this->tenant->id()) ?? self::fail('tenant missing');
        self::getContainer()->get(TenantLifecycle::class)->changeAdminVisibility($tenant, $visibility);
        // Handle the queued re-seal the way the worker does.
        $transport = self::getContainer()->get('messenger.transport.async');
        self::assertInstanceOf(InMemoryTransport::class, $transport);
        $queued = array_filter($transport->getSent(), static fn ($envelope): bool => $envelope->getMessage() instanceof ResealVault);
        self::assertNotEmpty($queued);
        $transport->reset();
        foreach ($queued as $envelope) {
            self::assertSame($this->tenant->id()->value, $envelope->last(TenantStamp::class)?->tenantId);
            self::getContainer()->get(MessageBusInterface::class)->dispatch($envelope->with(new ReceivedStamp('async')));
        }
    }

    private function currentVersion(string $title): int
    {
        $value = self::getContainer()->get(Connection::class)->fetchOne('SELECT current_version FROM items WHERE tenant_id = ? AND title = ?', [$this->tenant->id()->value, $title]);

        return is_numeric($value) ? (int) $value : -1;
    }

    private function itemCount(): int
    {
        $value = self::getContainer()->get(Connection::class)->fetchOne('SELECT COUNT(*) FROM items WHERE tenant_id = ?', [$this->tenant->id()->value]);

        return is_numeric($value) ? (int) $value : -1;
    }

    /**
     * @return list<string>
     */
    private function auditActions(): array
    {
        return array_values(array_filter(self::getContainer()->get(Connection::class)->fetchFirstColumn(
            'SELECT action FROM audit_events WHERE tenant_id = ? ORDER BY sequence',
            [$this->tenant->id()->value],
        ), \is_string(...)));
    }
}
