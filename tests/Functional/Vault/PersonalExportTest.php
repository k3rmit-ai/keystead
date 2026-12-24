<?php

declare(strict_types=1);

namespace Keystead\Tests\Functional\Vault;

use Doctrine\DBAL\Connection;
use Doctrine\ORM\EntityManagerInterface;
use Keystead\Crypto\PasswordProtectedJson;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Security\AuthenticatedAccount;
use Keystead\Import\Http\ImportController;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tenancy\TenantDataEraser;
use Keystead\Tests\Support\AccountFixtures;
use Keystead\Vault\Domain\ItemMetadata;
use Keystead\Vault\Domain\ItemType;
use Keystead\Vault\Domain\SecretFields;
use Keystead\Vault\Export\BitwardenJsonExport;
use Keystead\Vault\Export\PersonalExport;
use Keystead\Vault\Http\ExportController;
use Keystead\Vault\Vault;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\DomCrawler\Field\FileFormField;

/**
 * Personal export (ADR 0044): encrypted always, unencrypted only where the
 * tenant allows it, two-step verification required, and the encrypted file
 * goes back into Keystead with its password.
 */
#[CoversClass(ExportController::class)]
#[CoversClass(PersonalExport::class)]
#[CoversClass(BitwardenJsonExport::class)]
#[CoversClass(ImportController::class)]
#[Group('database')]
final class PersonalExportTest extends WebTestCase
{
    private const string FILE_PASSWORD = 'export file password 42';

    private KernelBrowser $client;
    private AccountFixtures $fixtures;
    private Tenant $tenant;
    private TenantUser $user;
    private string $secret;
    /** Starts at the current step, which stays valid if a 30-second boundary passes. */
    private int $step = 0;
    /** @var list<string> */
    private array $uploads = [];

    protected function setUp(): void
    {
        $this->client = self::createClient([], ['HTTP_ACCEPT_LANGUAGE' => 'en']);
        $this->fixtures = new AccountFixtures(self::getContainer());
        $this->tenant = $this->fixtures->tenant('EXPORT');
        $this->user = $this->fixtures->user($this->tenant, 'owner');
        [$this->secret] = $this->fixtures->enableTotp($this->user, $this->tenant);
        $this->inTenant(static function (Vault $vault, TenantUser $user): void {
            $root = $vault->personalRoot($user);
            $vault->createItem($root, ItemType::Login, new ItemMetadata('Mail', 'owner@example.test', 'https://mail.example.test'), new SecretFields(['password' => 'mail-pw', 'totp' => 'JBSWY3DPEHPK3PXP', 'notes' => 'Läuft', 'custom_fields' => '[{"label":"PIN","masked":true}]', 'custom_1' => '1234']), $user);
            $sub = $vault->createFolder('Banking', $root, $user);
            $vault->createItem($sub, ItemType::Card, new ItemMetadata('Visa'), new SecretFields(['cardholder' => 'O. Wner', 'number' => '4111111111111111', 'expiry' => '09/29', 'cvc' => '123']), $user);
            $vault->createItem($sub, ItemType::Wifi, new ItemMetadata('Home Wi-Fi'), new SecretFields(['ssid' => 'home', 'password' => 'wifi-pw']), $user);
        });
    }

    protected function tearDown(): void
    {
        foreach ($this->uploads as $path) {
            @unlink($path);
        }
        $container = self::getContainer();
        $container->get(Connection::class)->transactional(fn () => $container->get(TenantDataEraser::class)->erase($this->tenant->id()));
        $this->fixtures->cleanUp();
        parent::tearDown();
    }

    public function testEncryptedExportOpensAndImportsAgain(): void
    {
        $this->signIn();
        $crawler = $this->client->request('GET', '/account/export');
        self::assertResponseIsSuccessful();
        self::assertResponseHeaderSame('Cache-Control', 'no-store, private');
        self::assertCount(0, $crawler->filter('input[value=plaintext]'), 'unencrypted export is off by default');

        // Unencrypted is refused even when posted directly.
        $token = (string) $crawler->filter('input[name=_csrf_token]')->last()->attr('value');
        $this->client->request('POST', '/account/export', ['_csrf_token' => $token, 'format' => 'plaintext', 'code' => $this->code()]);
        self::assertResponseStatusCodeSame(422);
        self::assertSelectorTextContains('[role=alert]', 'does not allow unencrypted');

        $crawler = $this->client->request('GET', '/account/export');
        $this->client->submit($crawler->selectButton('Download export')->form(['password' => self::FILE_PASSWORD, 'password_repeat' => self::FILE_PASSWORD]));
        self::assertResponseIsSuccessful();
        self::assertStringContainsString('attachment; filename=keystead-export-', (string) $this->client->getResponse()->headers->get('Content-Disposition'));
        $file = (string) $this->client->getResponse()->getContent();
        self::assertStringNotContainsString('mail-pw', $file);
        $document = json_decode($file, true, 8, \JSON_THROW_ON_ERROR);
        self::assertIsArray($document);
        $plain = json_decode(PasswordProtectedJson::decrypt($document, self::FILE_PASSWORD), true, 16, \JSON_THROW_ON_ERROR);
        self::assertIsArray($plain);
        self::assertFalse($plain['encrypted'] ?? null);
        $items = [];
        foreach ((array) ($plain['items'] ?? []) as $item) {
            self::assertIsArray($item);
            $name = $item['name'] ?? null;
            self::assertIsString($name);
            $items[$name] = $item;
        }
        self::assertSame(['Home Wi-Fi', 'Mail', 'Visa'], array_keys(array_sort($items)));
        $login = $items['Mail']['login'] ?? null;
        self::assertIsArray($login);
        self::assertSame('mail-pw', $login['password'] ?? null);
        self::assertSame('JBSWY3DPEHPK3PXP', $login['totp'] ?? null);
        self::assertSame([['match' => null, 'uri' => 'https://mail.example.test']], $login['uris'] ?? null);
        self::assertSame([['name' => 'PIN', 'value' => '1234', 'type' => 1, 'linkedId' => null]], $items['Mail']['fields'] ?? null);
        self::assertSame(['cardholderName' => 'O. Wner', 'brand' => null, 'number' => '4111111111111111', 'expMonth' => '9', 'expYear' => '2029', 'code' => '123'], $items['Visa']['card'] ?? null);
        self::assertSame(2, $items['Home Wi-Fi']['type'] ?? null);
        self::assertSame([['id' => $items['Visa']['folderId'] ?? '', 'name' => 'Banking']], $plain['folders'] ?? null);
        self::assertEquals(1, self::getContainer()->get(Connection::class)->fetchOne("SELECT COUNT(*) FROM audit_events WHERE tenant_id = ? AND action = 'vault.exported'", [$this->tenant->id()->value]));

        // Back into Keystead: without the password, with a wrong one, with the right one.
        $exportPath = (string) tempnam(sys_get_temp_dir(), 'kexp');
        $this->uploads[] = $exportPath;
        file_put_contents($exportPath, $file);
        $root = $this->inTenant(static fn (Vault $vault, TenantUser $user): string => $vault->personalRoot($user)->id());
        foreach (['' => 'password protected', 'wrong password!!' => 'password of the file is wrong', self::FILE_PASSWORD => null] as $password => $error) {
            $temp = (string) tempnam(sys_get_temp_dir(), 'kimp');
            $copy = $temp.'.json';
            $this->uploads[] = $temp;
            $this->uploads[] = $copy;
            copy($exportPath, $copy);
            $crawler = $this->client->request('GET', '/vault/folders/'.$root.'/import');
            $form = $crawler->filter('form[enctype="multipart/form-data"]')->form(['format' => 'bitwarden_json', 'file_password' => $password]);
            $upload = $form->get('file');
            self::assertInstanceOf(FileFormField::class, $upload);
            $upload->upload($copy);
            $this->client->submit($form);
            \Keystead\Tests\Support\ImportWorker::finish($this->client, self::getContainer());
            if (null !== $error) {
                self::assertResponseStatusCodeSame(422);
                self::assertSelectorTextContains('main', $error);
            } else {
                self::assertResponseIsSuccessful();
                self::assertSelectorTextContains('main', '3');
                self::assertSelectorExists('input[name="ticket"]');
            }
        }
    }

    public function testUnencryptedExportWhenTheTenantAllowsIt(): void
    {
        $this->inTenant(function (): void {
            $em = self::getContainer()->get(EntityManagerInterface::class);
            $tenant = $em->find(Tenant::class, $this->tenant->id()->value);
            self::assertInstanceOf(Tenant::class, $tenant);
            $tenant->changePlaintextExport(true);
            $em->flush();
        });
        $this->signIn();
        $crawler = $this->client->request('GET', '/account/export');
        $this->client->submit($crawler->selectButton('Download export')->form(['format' => 'plaintext', 'code' => $this->code()]));
        self::assertResponseIsSuccessful();
        self::assertStringContainsString('"value": "wifi-pw"', (string) $this->client->getResponse()->getContent());
        self::assertEquals(1, self::getContainer()->get(Connection::class)->fetchOne("SELECT COUNT(*) FROM audit_events WHERE tenant_id = ? AND action = 'vault.exported' AND context LIKE '%plaintext%'", [$this->tenant->id()->value]));
    }

    public function testExportingNeedsTwoStepVerification(): void
    {
        $other = $this->fixtures->user($this->tenant, 'nofactor');
        $managed = $this->inTenant(static fn (Vault $vault, TenantUser $user): ?TenantUser => self::getContainer()->get(EntityManagerInterface::class)->find(TenantUser::class, $other->id()));
        self::assertInstanceOf(TenantUser::class, $managed);
        $this->client->loginUser(AuthenticatedAccount::forTenantUser($managed, $this->tenant->prefix()->value), 'main');

        $crawler = $this->client->request('GET', '/account/export');
        self::assertSelectorTextContains('main', 'needs two-step verification');
        self::assertCount(0, $crawler->filter('form.item-form'));
    }

    private function signIn(): void
    {
        $user = $this->inTenant(static fn (Vault $vault, TenantUser $user): TenantUser => $user);
        $this->client->loginUser(AuthenticatedAccount::forTenantUser($user, $this->tenant->prefix()->value), 'main');
    }

    private function code(): string
    {
        return AccountFixtures::code($this->secret, $this->step++);
    }

    /**
     * @template T
     *
     * @param callable(Vault, TenantUser): T $callback
     *
     * @return T
     */
    private function inTenant(callable $callback): mixed
    {
        $container = self::getContainer();
        $em = $container->get(EntityManagerInterface::class);
        $em->clear();

        return $container->get(TenantContext::class)->runAs($this->tenant->id(), function () use ($callback, $container, $em): mixed {
            $user = $em->find(TenantUser::class, $this->user->id());
            self::assertInstanceOf(TenantUser::class, $user);

            return $callback($container->get(Vault::class), $user);
        });
    }
}

/**
 * @template T
 *
 * @param array<string, T> $values
 *
 * @return array<string, T>
 */
function array_sort(array $values): array
{
    ksort($values, \SORT_STRING);

    return $values;
}
