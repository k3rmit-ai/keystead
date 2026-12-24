<?php

declare(strict_types=1);

namespace Keystead\Tests\Functional\Vault;

use Doctrine\DBAL\Connection;
use Doctrine\ORM\EntityManagerInterface;
use Keystead\Admin\Http\PasswordPolicyController;
use Keystead\Identity\Account\TenantRole;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Security\AuthenticatedAccount;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tests\Support\AccountFixtures;
use Keystead\Vault\Policy\PasswordPolicies;
use Keystead\Vault\Vault;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\DomCrawler\Crawler;
use Symfony\Component\DomCrawler\Field\ChoiceFormField;

/**
 * Password policies for vault items (ADR 0039): set by tenant
 * administrators, followed by the generator, enforced on new and changed
 * passwords.
 */
#[CoversClass(PasswordPolicies::class)]
#[CoversClass(PasswordPolicyController::class)]
#[CoversClass(Vault::class)]
#[Group('database')]
final class PasswordPolicyTest extends WebTestCase
{
    private const string STRONG = 'Strong-Enough-Passw0rd';
    private const string WEAK = 'weakpass';

    private KernelBrowser $client;
    private AccountFixtures $fixtures;
    private Tenant $tenant;
    private TenantUser $admin;
    private string $secret;
    private int $step = 0;

    protected function setUp(): void
    {
        $this->client = self::createClient([], ['HTTP_ACCEPT_LANGUAGE' => 'en']);
        $this->fixtures = new AccountFixtures(self::getContainer());
        $this->tenant = $this->fixtures->tenant('POLICY');
        $this->admin = $this->fixtures->user($this->tenant, 'chief', TenantRole::TenantAdmin);
        [$this->secret] = $this->fixtures->enableTotp($this->admin, $this->tenant);
        self::getContainer()->get('cache.rate_limiter')->clear();
    }

    protected function tearDown(): void
    {
        $this->fixtures->cleanUp();
        parent::tearDown();
    }

    public function testTheDefaultWarnsAndTheUserMayConfirm(): void
    {
        $this->signIn($this->admin);
        $this->savePolicy('tenant', ['min_length' => '14', 'lower' => '1', 'upper' => '1', 'digit' => '1', 'mode' => 'warn', 'max_age_days' => '180']);
        self::assertSame(1, $this->number("SELECT COUNT(*) FROM audit_events WHERE action = 'password_policy.changed' AND tenant_id = ?"));

        $user = $this->fixtures->user($this->tenant, 'alice');
        $this->signIn($user);
        $crawler = $this->client->request('GET', $this->personalFolderUrl().'/items/new/login');
        self::assertSelectorTextContains('#password-policy-hint', 'at least 14 characters');
        self::assertSame('14', $crawler->filter('#password-length')->attr('min'));
        self::assertSame('20', $crawler->filter('#password-length')->attr('value'));
        self::assertNotNull($crawler->filter('input[data-generator-target="upper"]')->attr('disabled'), 'a required class cannot be switched off');
        self::assertNull($crawler->filter('input[data-generator-target="symbols"]')->attr('disabled'));

        $form = $crawler->selectButton('Save')->form(['title' => 'Router', 'password' => self::WEAK]);
        $crawler = $this->client->submit($form);
        self::assertResponseStatusCodeSame(422);
        self::assertSame(['Shorter than 14 characters', 'No capital letter', 'No digit'], $crawler->filter('.policy-violation li')->each(static fn (Crawler $li): string => trim($li->text())));
        self::assertSame(0, $this->number('SELECT COUNT(*) FROM items WHERE tenant_id = ?'));

        $form = $crawler->selectButton('Save')->form(['title' => 'Router', 'password' => self::WEAK]);
        $confirm = $form['policy_confirmed'];
        self::assertInstanceOf(ChoiceFormField::class, $confirm);
        $confirm->tick();
        $this->client->submit($form);
        self::assertResponseStatusCodeSame(303, 'saved after the confirmation');
    }

    public function testAFolderPolicyBlocksButOldPasswordsDoNotStopEditing(): void
    {
        $this->signIn($this->admin);
        $folderUrl = $this->sharedFolder('Operations');
        $item = $this->createLogin($folderUrl, self::WEAK, 'Old switch');

        $crawler = $this->client->request('GET', '/settings/password-policies?folder='.basename($folderUrl));
        self::assertSelectorTextContains('main', 'Operations');
        $this->savePolicy(basename($folderUrl), ['min_length' => '16', 'symbol' => '1', 'mode' => 'block', 'max_age_days' => ''], $crawler);

        $crawler = $this->client->request('GET', $folderUrl.'/items/new/login');
        $form = $crawler->selectButton('Save')->form(['title' => 'New switch', 'password' => self::WEAK]);
        $crawler = $this->client->request('POST', $form->getUri(), $form->getPhpValues() + ['policy_confirmed' => '1']);
        self::assertResponseStatusCodeSame(422, 'block: a confirmation does not help');
        self::assertSelectorTextContains('.policy-violation', 'cannot be saved');
        self::assertCount(0, $crawler->filter('#policy_confirmed'));
        $this->client->submit($crawler->selectButton('Save')->form(['title' => 'New switch', 'password' => self::STRONG]));
        self::assertResponseStatusCodeSame(303);

        // The old weak password stays; editing the title is fine, changing to another weak one is not.
        $crawler = $this->client->request('GET', $item.'/edit');
        $this->client->submit($crawler->selectButton('Save')->form(['title' => 'Old switch, renamed']));
        self::assertResponseStatusCodeSame(303);
        $crawler = $this->client->request('GET', $item.'/edit');
        $this->client->submit($crawler->selectButton('Save')->form(['password' => 'other-weak']));
        self::assertResponseStatusCodeSame(422);

        // The default does not apply in the folder, the folder policy not in personal folders.
        $this->savePolicy('tenant', ['min_length' => '30', 'mode' => 'block', 'max_age_days' => '']);
        $this->createLogin($folderUrl, self::STRONG, 'Firewall');
        $crawler = $this->client->request('GET', $this->personalFolderUrl().'/items/new/login');
        $this->client->submit($crawler->selectButton('Save')->form(['title' => 'Mine', 'password' => self::STRONG]));
        self::assertResponseStatusCodeSame(422, 'the default (30 characters) applies in personal folders');

        $crawler = $this->client->request('GET', '/settings/password-policies');
        $form = $crawler->filter('form.policy-form')->eq(1)->selectButton('Remove policy')->form();
        $this->client->submit($form, $form->has('code') ? ['code' => $this->code()] : []);
        self::assertResponseRedirects('/settings/password-policies');
        self::assertSame(1, $this->number('SELECT COUNT(*) FROM password_policies WHERE tenant_id = ?'), 'only the default is left');
    }

    public function testImportsReportPasswordsThatBreakThePolicy(): void
    {
        $this->signIn($this->admin);
        $this->savePolicy('tenant', ['min_length' => '40', 'mode' => 'block', 'max_age_days' => '']);
        $crawler = $this->client->request('GET', $this->personalFolderUrl().'/import');
        $temp = (string) tempnam(sys_get_temp_dir(), 'kpol');
        @unlink($temp);
        $path = $temp.'.json';
        copy(__DIR__.'/../../Fixtures/Import/bitwarden.json', $path);
        $form = $crawler->filter('form[enctype="multipart/form-data"]')->form();
        $form->setValues(['format' => 'bitwarden_json']);
        $file = $form->get('file');
        self::assertInstanceOf(\Symfony\Component\DomCrawler\Field\FileFormField::class, $file);
        $file->upload($path);
        $this->client->submit($form);
        \Keystead\Tests\Support\ImportWorker::finish($this->client, self::getContainer());
        @unlink($path);
        self::assertResponseIsSuccessful('never refused for the policy');
        self::assertSelectorTextContains('main', 'One password does not meet the password policy');
    }

    public function testOnlyAdministratorsWithACodeChangePolicies(): void
    {
        $this->signIn($this->fixtures->user($this->tenant, 'bob'));
        $this->client->request('GET', '/settings/password-policies');
        self::assertResponseStatusCodeSame(403);

        $this->signIn($this->admin);
        $crawler = $this->client->request('GET', '/settings/password-policies');
        $this->client->submit($crawler->filter('form.policy-form')->first()->form(['min_length' => '12', 'code' => '000000']));
        self::assertResponseStatusCodeSame(422);
        $crawler = $this->client->getCrawler();
        $this->client->submit($crawler->filter('form.policy-form')->first()->form(['min_length' => '7', 'code' => $this->code()]));
        self::assertResponseStatusCodeSame(422);
        self::assertSelectorTextContains('[role=alert]', 'Check the values');
        $token = (string) $this->client->getCrawler()->filter('form.policy-form input[name=_csrf_token]')->attr('value');
        $personal = $this->personalFolderId();
        $this->client->request('POST', '/settings/password-policies', ['scope' => $personal, 'min_length' => '12', 'mode' => 'warn', 'max_age_days' => '', '_csrf_token' => $token]);
        self::assertResponseStatusCodeSame(422, 'no policies for personal folders');
        self::assertSame(0, $this->number('SELECT COUNT(*) FROM password_policies WHERE tenant_id = ?'));
    }

    /**
     * @param array<string, string> $values
     */
    private function savePolicy(string $scope, array $values, ?Crawler $crawler = null): void
    {
        $crawler ??= $this->client->request('GET', '/settings/password-policies');
        $form = $crawler->filter('form.policy-form input[name=scope][value="'.$scope.'"]')->closest('form');
        self::assertNotNull($form);
        $form = $form->selectButton('Save')->form();
        foreach (['lower', 'upper', 'digit', 'symbol'] as $class) {
            $box = $form[$class];
            if (!isset($values[$class]) && $box instanceof ChoiceFormField) {
                $box->untick();
            }
        }
        $this->client->submit($form, $values + ($form->has('code') ? ['code' => $this->code()] : []));
        self::assertResponseRedirects('/settings/password-policies');
    }

    private function sharedFolder(string $name): string
    {
        $crawler = $this->client->request('GET', $this->personalFolderUrl());
        $form = $crawler->filter('#new-top-folder')->closest('form');
        self::assertNotNull($form);
        $this->client->submit($form->form(['name' => $name]));
        self::assertResponseStatusCodeSame(303);
        $this->client->followRedirect();

        return $this->client->getRequest()->getPathInfo();
    }

    private function createLogin(string $folderUrl, string $password, string $title): string
    {
        $crawler = $this->client->request('GET', $folderUrl.'/items/new/login');
        $this->client->submit($crawler->selectButton('Save')->form(['title' => $title, 'password' => $password]));
        self::assertResponseStatusCodeSame(303);
        $this->client->followRedirect();

        return $this->client->getRequest()->getPathInfo();
    }

    private function personalFolderUrl(): string
    {
        $this->client->request('GET', '/vault');

        return (string) $this->client->getResponse()->headers->get('Location');
    }

    private function personalFolderId(): string
    {
        return basename($this->personalFolderUrl());
    }

    private function code(): string
    {
        return AccountFixtures::code($this->secret, $this->step++);
    }

    private function number(string $sql): int
    {
        $value = self::getContainer()->get(Connection::class)->fetchOne($sql, [$this->tenant->id()->value]);

        return is_numeric($value) ? (int) $value : -1;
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
