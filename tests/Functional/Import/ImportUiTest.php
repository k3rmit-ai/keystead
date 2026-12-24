<?php

declare(strict_types=1);

namespace Keystead\Tests\Functional\Import;

use Doctrine\DBAL\Connection;
use Doctrine\ORM\EntityManagerInterface;
use Keystead\Identity\Account\TenantRole;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Security\AuthenticatedAccount;
use Keystead\Import\Http\ImportController;
use Keystead\Import\Planner;
use Keystead\Import\Staging;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tenancy\TenantDataEraser;
use Keystead\Tests\Support\AccountFixtures;
use Keystead\Tests\Support\ImportWorker;
use Keystead\Vault\Domain\ImportedItem;
use Keystead\Vault\Vault;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\DomCrawler\Crawler;
use Symfony\Component\DomCrawler\Field\FileFormField;

/**
 * Importing end to end: upload, preview without secrets, confirm once,
 * all or nothing, permissions.
 */
#[CoversClass(ImportController::class)]
#[CoversClass(Staging::class)]
#[CoversClass(Planner::class)]
#[CoversClass(Vault::class)]
#[CoversClass(ImportedItem::class)]
#[Group('database')]
final class ImportUiTest extends WebTestCase
{
    private KernelBrowser $client;
    private AccountFixtures $fixtures;
    private Tenant $tenant;
    /** @var list<string> */
    private array $uploads = [];

    protected function setUp(): void
    {
        $this->client = self::createClient([], ['HTTP_ACCEPT_LANGUAGE' => 'en']);
        $this->fixtures = new AccountFixtures(self::getContainer());
        $this->tenant = $this->fixtures->tenant('IMPORTUI');
    }

    protected function tearDown(): void
    {
        foreach ($this->uploads as $path) {
            if (is_file($path)) {
                unlink($path);
            }
        }
        self::getContainer()->get(TenantDataEraser::class)->erase($this->tenant->id());
        $this->fixtures->cleanUp();
        parent::tearDown();
    }

    public function testKeePassImportWithPreviewAndConfirmation(): void
    {
        $this->signIn($this->fixtures->user($this->tenant, 'alice'));
        $folderUrl = $this->personalFolderUrl();
        $crawler = $this->client->request('GET', $folderUrl);
        $crawler = $this->client->click($crawler->selectLink('Import')->link());
        self::assertSelectorTextContains('h1', 'Import');
        self::assertResponseHeaderSame('Cache-Control', 'no-store, private');
        self::assertSame('false', $crawler->filter('form[enctype="multipart/form-data"]')->attr('data-turbo'));

        $crawler = $this->upload($crawler, 'keepass.xml', 'keepass_xml');
        self::assertResponseIsSuccessful();
        $page = (string) $this->client->getResponse()->getContent();
        self::assertSelectorTextContains('h1', 'Import preview');
        self::assertStringContainsString('3 entries and 2 new folders', $page);
        self::assertStringContainsString('1 attachment', $page);
        self::assertStringContainsString('2 old versions', $page);
        self::assertStringContainsString('2 entries in the recycle bin', $page);
        self::assertSame(['Mail server', 'Shop', 'account-42'], $crawler->filter('table.import-preview tbody tr td:nth-child(3)')->each(static fn (Crawler $td): string => $td->text()));
        foreach (['root-pw-1', 'shop-pw', 'bank-pw', '4711', 'JBSWY3DPEHPK3PXP', 'line 2'] as $secret) {
            self::assertStringNotContainsString($secret, $page, 'the preview shows no secret values');
        }
        self::assertSame(0, $this->itemCount(), 'nothing is saved before the confirmation');

        $ticket = self::ticket($crawler);
        $this->client->submit($crawler->selectButton('Import 3 entries')->form());
        self::assertResponseRedirects($folderUrl, 303);
        $crawler = $this->client->followRedirect();
        self::assertSelectorTextContains('.flash-success', '3 entries imported, 2 folders created.');
        self::assertSame(3, $this->itemCount());

        // Secrets arrive intact and readable.
        $crawler = $this->client->click($crawler->selectLink('Mail server')->link());
        $crawler = $this->client->submit($crawler->selectButton('Show secrets')->form());
        self::assertSame('root-pw-1', $crawler->filter('#secrets-password')->attr('value'));
        // Custom fields of the export appear as custom fields labelled with their name (ADR 0031).
        self::assertSame('pin_code', $crawler->filter('label[for="secrets-custom-1"]')->text());
        self::assertSame('4711', $crawler->filter('#secrets-custom-1')->attr('value'));
        self::assertSame("line 1\nline 2", $crawler->filter('textarea#secrets-notes')->text(normalizeWhitespace: false));

        $crawler = $this->client->request('GET', $folderUrl);
        $crawler = $this->client->click($crawler->filter('main')->selectLink('Internet')->link());
        $this->client->click($crawler->filter('main')->selectLink('Banking')->link());
        self::assertSelectorTextContains('main', 'account-42');

        $actions = $this->auditActions();
        self::assertContains('vault.imported', $actions);
        self::assertCount(3, array_keys($actions, 'item.created', true));
        $context = self::getContainer()->get(Connection::class)->fetchOne("SELECT context FROM audit_events WHERE tenant_id = ? AND action = 'vault.imported'", [$this->tenant->id()->value]);
        self::assertIsString($context);
        self::assertEquals(['format' => 'keepass_xml', 'skipped' => 5, 'items' => 3, 'folders' => 2], json_decode($context, true));

        // A ticket works once.
        $this->client->request('POST', $folderUrl.'/import/confirm', ['_csrf_token' => $this->csrfToken($folderUrl), 'ticket' => $ticket]);
        self::assertResponseRedirects($folderUrl.'/import', 303);
        $this->client->followRedirect();
        self::assertSelectorTextContains('.flash-error', 'expired or was already used');
        self::assertSame(3, $this->itemCount());
    }

    public function testTamperedTicketsAndDiscardedImportsImportNothing(): void
    {
        $this->signIn($this->fixtures->user($this->tenant, 'alice'));
        $folderUrl = $this->personalFolderUrl();
        $crawler = $this->upload($this->client->request('GET', $folderUrl.'/import'), 'bitwarden.json', 'bitwarden_json');
        self::assertResponseIsSuccessful();
        $ticket = self::ticket($crawler);
        [$id, $key] = explode('.', $ticket) + ['', ''];

        $this->client->request('POST', $folderUrl.'/import/confirm', ['_csrf_token' => $this->csrfToken($folderUrl), 'ticket' => $id.'.'.strrev($key)]);
        self::assertResponseRedirects($folderUrl.'/import', 303);
        $this->client->followRedirect();
        self::assertSelectorTextContains('.flash-error', 'expired or was already used');
        self::assertSame(0, $this->itemCount(), 'a wrong key opens nothing');

        // The failed attempt used the staging up.
        $this->client->request('POST', $folderUrl.'/import/confirm', ['_csrf_token' => $this->csrfToken($folderUrl), 'ticket' => $ticket]);
        self::assertSame(0, $this->itemCount());

        $crawler = $this->upload($this->client->request('GET', $folderUrl.'/import'), 'bitwarden.json', 'bitwarden_json');
        $ticket = self::ticket($crawler);
        $this->client->submit($crawler->selectButton('Discard')->form());
        self::assertResponseRedirects($folderUrl, 303);
        $this->client->request('POST', $folderUrl.'/import/confirm', ['_csrf_token' => $this->csrfToken($folderUrl), 'ticket' => $ticket]);
        self::assertSame(0, $this->itemCount(), 'a discarded import cannot be confirmed');

        $crawler = $this->upload($this->client->request('GET', $folderUrl.'/import'), 'bitwarden.json', 'bitwarden_json');
        $this->client->submit($crawler->selectButton('Import 3 entries')->form(), ['_csrf_token' => 'wrong']);
        self::assertSame(0, $this->itemCount(), 'confirmations need a valid CSRF token');
    }

    public function testEntriesThatDoNotFitBlockTheWholeImport(): void
    {
        $this->signIn($this->fixtures->user($this->tenant, 'alice'));
        $folderUrl = $this->personalFolderUrl();
        $csv = "Title,Username,Password\nGood,u,p\n".str_repeat('T', 191).",u,p\n";
        $crawler = $this->upload($this->client->request('GET', $folderUrl.'/import'), $csv, 'keepass_csv', inline: true);

        self::assertResponseStatusCodeSame(422);
        self::assertSelectorTextContains('.flash-error', '1 entry cannot be imported');
        self::assertSelectorTextContains('.import-errors', 'Entry 2');
        self::assertSelectorTextContains('.import-errors', 'longer than 190 characters');
        self::assertCount(0, $crawler->filter('input[name="ticket"]'), 'nothing to confirm');
        self::assertSame(0, $this->itemCount());
    }

    public function testTheWorkerParsesAndACrashedParseFails(): void
    {
        $this->signIn($this->fixtures->user($this->tenant, 'carol'));
        $folderUrl = $this->personalFolderUrl();
        $connection = self::getContainer()->get(Connection::class);

        // The upload answers with the waiting page; nothing is parsed in the web server.
        $form = $this->uploadForm($this->client->request('GET', $folderUrl.'/import'), 'bitwarden.json', 'bitwarden_json');
        $this->client->submit($form);
        self::assertResponseStatusCodeSame(202);
        self::assertSelectorTextContains('h1', 'Reading the file');
        self::assertEquals('pending', $connection->fetchOne('SELECT state FROM import_jobs WHERE user_id = ?', [$this->userId('carol')]));
        $transport = self::getContainer()->get('messenger.transport.async');
        self::assertInstanceOf(\Symfony\Component\Messenger\Transport\InMemory\InMemoryTransport::class, $transport);
        $messages = array_values(array_map(static fn ($envelope): object => $envelope->getMessage(), $transport->getSent()));
        self::assertCount(1, $messages);
        self::assertInstanceOf(\Keystead\Import\ParseImport::class, $messages[0]);

        // Still waiting after a while: the page points at the worker.
        $connection->executeStatement('UPDATE import_jobs SET created_at = ? WHERE user_id = ?', [gmdate('Y-m-d H:i:s', time() - 45), $this->userId('carol')]);
        $this->client->submit($this->client->getCrawler()->filter('form[action$="/import/ready"]')->form());
        self::assertResponseStatusCodeSame(202);
        self::assertSelectorTextContains('main', 'background worker may not be running');

        // A worker that died while parsing leaves the job in "parsing": the next delivery fails it.
        $connection->executeStatement("UPDATE import_jobs SET state = 'parsing' WHERE user_id = ?", [$this->userId('carol')]);
        self::getContainer()->get(\Keystead\Import\ParseImportHandler::class)($messages[0]);
        $this->client->submit($this->client->getCrawler()->filter('form[action$="/import/ready"]')->form());
        self::assertResponseStatusCodeSame(422);
        self::assertSelectorTextContains('.flash-error', 'stopped the background worker');
        self::assertEquals(0, $connection->fetchOne('SELECT COUNT(*) FROM import_jobs WHERE user_id = ?', [$this->userId('carol')]));
        // A message that waited longer than a job lives is dropped without decrypting,
        // and the hourly purge removes abandoned jobs (review 1.0, #4).
        $form = $this->uploadForm($this->client->request('GET', $folderUrl.'/import'), 'bitwarden.json', 'bitwarden_json');
        $this->client->submit($form);
        $transport = self::getContainer()->get('messenger.transport.async');
        self::assertInstanceOf(\Symfony\Component\Messenger\Transport\InMemory\InMemoryTransport::class, $transport);
        $sent = array_values($transport->getSent());
        self::assertCount(1, $sent);
        $late = $sent[0]->getMessage();
        self::assertInstanceOf(\Keystead\Import\ParseImport::class, $late);
        $connection->executeStatement('UPDATE import_jobs SET created_at = ? WHERE user_id = ?', [gmdate('Y-m-d H:i:s', time() - Staging::LIFETIME - 60), $this->userId('carol')]);
        self::getContainer()->get(\Keystead\Import\ParseImportHandler::class)($late);
        self::assertEquals(0, $connection->fetchOne('SELECT COUNT(*) FROM import_jobs WHERE user_id = ?', [$this->userId('carol')]));

        $form = $this->uploadForm($this->client->request('GET', $folderUrl.'/import'), 'bitwarden.json', 'bitwarden_json');
        $this->client->submit($form);
        $connection->executeStatement('UPDATE import_jobs SET created_at = ? WHERE user_id = ?', [gmdate('Y-m-d H:i:s', time() - Staging::LIFETIME - 60), $this->userId('carol')]);
        self::getContainer()->get(\Keystead\Import\PurgeImportJobsHandler::class)(new \Keystead\Import\PurgeImportJobs());
        self::assertEquals(0, $connection->fetchOne('SELECT COUNT(*) FROM import_jobs WHERE user_id = ?', [$this->userId('carol')]));
    }

    public function testUnreadableFilesAreExplainedInTheUserLanguage(): void
    {
        $this->signIn($this->fixtures->user($this->tenant, 'alice'));
        $folderUrl = $this->personalFolderUrl();

        $this->upload($this->client->request('GET', $folderUrl.'/import'), 'bitwarden-encrypted.json', 'bitwarden_json');
        self::assertResponseStatusCodeSame(422);
        self::assertSelectorTextContains('.flash-error', 'password protected. Enter its password');

        $this->client->setServerParameter('HTTP_ACCEPT_LANGUAGE', 'de');
        $crawler = $this->upload($this->client->request('GET', $folderUrl.'/import'), 'keepass.xml', 'bitwarden_json');
        self::assertResponseStatusCodeSame(422);
        self::assertSelectorTextContains('.flash-error', 'beschädigt oder nicht im gewählten Format');
        self::assertNotNull($crawler->filter('#format-bitwarden_json')->attr('checked'), 'the chosen format stays selected');

        // A KeePass XML file chosen as Bitwarden JSON: refused by its name before reading.
        $this->client->submit($this->uploadForm($this->client->request('GET', $folderUrl.'/import'), 'keepass.xml', 'bitwarden_json', name: 'Database.XML'));
        self::assertResponseStatusCodeSame(422);
        self::assertSelectorTextContains('.flash-error', 'nicht auf die Endung des gewählten Formats');

        $this->client->setServerParameter('HTTP_ACCEPT_LANGUAGE', 'en');
        $crawler = $this->client->request('GET', $folderUrl.'/import');
        $this->client->submit($crawler->selectButton('Show preview')->form(['format' => 'keepass_xml']));
        self::assertResponseStatusCodeSame(422);
        self::assertSelectorTextContains('.flash-error', 'Choose a file.');
    }

    public function testWritersImportFlatAndReadersNotAtAll(): void
    {
        $manager = $this->fixtures->user($this->tenant, 'mia', TenantRole::Manager);
        $writer = $this->fixtures->user($this->tenant, 'will');
        $reader = $this->fixtures->user($this->tenant, 'rita');
        $this->signIn($manager);
        $crawler = $this->client->request('GET', $this->personalFolderUrl());
        $form = $crawler->filter('#new-top-folder')->closest('form') ?? self::fail('no form');
        $this->client->submit($form->form(['name' => 'Team']));
        $this->client->followRedirect();
        $teamUrl = $this->client->getRequest()->getPathInfo();
        $this->setRule($teamUrl.'/access', 'will', 'write');
        $this->setRule($teamUrl.'/access', 'rita', 'read');

        $this->signIn($writer);
        $crawler = $this->client->request('GET', $teamUrl.'/import');
        self::assertResponseIsSuccessful();
        self::assertNotNull($crawler->filter('#keep_folders')->attr('disabled'), 'writers cannot create subfolders');
        $crawler = $this->upload($crawler, 'keepass.xml', 'keepass_xml');
        self::assertSelectorTextContains('main', 'All entries go directly into this folder.');
        $this->client->submit($crawler->selectButton('Import 3 entries')->form());
        $this->client->followRedirect();
        self::assertSelectorTextContains('.flash-success', '3 entries imported.');
        self::assertEquals(0, self::getContainer()->get(Connection::class)->fetchOne("SELECT COUNT(*) FROM folders WHERE tenant_id = ? AND name = 'Internet'", [$this->tenant->id()->value]));

        // Every reader of the folder can open the imported secrets.
        $this->signIn($reader);
        $crawler = $this->client->request('GET', $teamUrl);
        self::assertCount(0, $crawler->selectLink('Import'));
        $crawler = $this->client->click($crawler->selectLink('Shop')->link());
        $crawler = $this->client->submit($crawler->selectButton('Show secrets')->form());
        self::assertSame('shop-pw', $crawler->filter('#secrets-password')->attr('value'));
        $this->client->request('GET', $teamUrl.'/import');
        self::assertResponseStatusCodeSame(403);
    }

    private function upload(Crawler $crawler, string $fixture, string $format, bool $inline = false): Crawler
    {
        $this->client->submit($this->uploadForm($crawler, $fixture, $format, $inline));

        return ImportWorker::finish($this->client, self::getContainer());
    }

    private function uploadForm(Crawler $crawler, string $fixture, string $format, bool $inline = false, ?string $name = null): \Symfony\Component\DomCrawler\Form
    {
        // The controller deletes the uploaded file: hand it a copy, named like an export of the format.
        $temp = (string) tempnam(sys_get_temp_dir(), 'kimp');
        $this->uploads[] = $temp;
        $path = $temp.'-'.($name ?? 'export.'.(\Keystead\Import\ImportFormat::tryFrom($format)?->extensions()[0] ?? 'txt'));
        $this->uploads[] = $path;
        file_put_contents($path, $inline ? $fixture : (string) file_get_contents(__DIR__.'/../../Fixtures/Import/'.$fixture));
        $form = $crawler->filter('form[enctype="multipart/form-data"]')->form();
        $form->setValues(['format' => $format]);
        $file = $form->get('file');
        self::assertInstanceOf(FileFormField::class, $file);
        $file->upload($path);

        return $form;
    }

    private static function ticket(Crawler $crawler): string
    {
        return $crawler->filter('input[name="ticket"]')->attr('value') ?? self::fail('No ticket.');
    }

    private function userId(string $username): string
    {
        $id = self::getContainer()->get(Connection::class)->fetchOne('SELECT id FROM users WHERE tenant_id = ? AND username = ?', [$this->tenant->id()->value, $username]);
        self::assertIsString($id);

        return $id;
    }

    private function csrfToken(string $folderUrl): string
    {
        $crawler = $this->client->request('GET', $folderUrl.'/import');

        return (string) $crawler->filter('form[enctype="multipart/form-data"] input[name="_csrf_token"]')->attr('value');
    }

    private function setRule(string $accessUrl, string $user, string $level): void
    {
        $crawler = $this->client->request('GET', $accessUrl);
        $this->client->submit($crawler->selectButton('Save rule')->form(['principal' => $user, 'level' => $level]));
        self::assertResponseRedirects($accessUrl);
    }

    private function signIn(TenantUser $user): void
    {
        $em = self::getContainer()->get(EntityManagerInterface::class);
        $em->clear();
        $managed = self::getContainer()->get(TenantContext::class)->runAs($this->tenant->id(), static fn (): ?TenantUser => $em->find(TenantUser::class, $user->id()));
        self::assertInstanceOf(TenantUser::class, $managed);
        $this->client->loginUser(AuthenticatedAccount::forTenantUser($managed, $this->tenant->prefix()->value), 'main');
    }

    private function personalFolderUrl(): string
    {
        $this->client->request('GET', '/vault');
        self::assertResponseRedirects();

        return (string) $this->client->getResponse()->headers->get('Location');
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
