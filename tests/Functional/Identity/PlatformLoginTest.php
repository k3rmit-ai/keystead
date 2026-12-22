<?php

declare(strict_types=1);

namespace Keystead\Tests\Functional\Identity;

use Doctrine\DBAL\Connection;
use Keystead\Identity\Account\PlatformAdmin;
use Keystead\Identity\Account\PlatformAdminSecretsRewrap;
use Keystead\Identity\Http\PlatformHomeController;
use Keystead\Identity\Security\PlatformAccountProvider;
use Keystead\Identity\Security\PlatformLoginAuthenticator;
use Keystead\Tests\Support\AccountFixtures;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;

#[CoversClass(PlatformLoginAuthenticator::class)]
#[CoversClass(PlatformAccountProvider::class)]
#[CoversClass(PlatformHomeController::class)]
#[CoversClass(PlatformAdminSecretsRewrap::class)]
#[Group('database')]
final class PlatformLoginTest extends WebTestCase
{
    private KernelBrowser $client;
    private AccountFixtures $fixtures;

    protected function setUp(): void
    {
        $this->client = self::createClient([], ['HTTP_ACCEPT_LANGUAGE' => 'en', 'REMOTE_ADDR' => '10.200.'.random_int(0, 255).'.'.random_int(1, 254)]);
        $this->fixtures = new AccountFixtures(self::getContainer());
    }

    protected function tearDown(): void
    {
        $this->fixtures->cleanUp();
        parent::tearDown();
    }

    public function testPlatformIsClosedWithoutSignIn(): void
    {
        $this->client->request('GET', '/platform');
        self::assertResponseRedirects('/platform/login');
    }

    public function testFirstSignInRequiresSetupThenTotpIsUsed(): void
    {
        $admin = $this->fixtures->admin();
        $this->login($admin->username());
        self::assertResponseRedirects('/platform/account/second-factor');

        $crawler = $this->client->request('GET', '/platform/account/second-factor');
        $secret = str_replace(' ', '', $crawler->filter('code.secret')->text());
        self::assertSame('false', $crawler->filter('main form')->attr('data-turbo'), 'Turbo would drop the 200 response with the recovery codes');
        $this->client->submitForm('Turn on', ['_code' => AccountFixtures::code($secret)]);
        self::assertSelectorCount(10, 'ol.recovery-codes li');

        $this->client->request('GET', '/platform');
        self::assertResponseRedirects('/platform/tenants');
        $this->client->followRedirect();
        self::assertResponseIsSuccessful();
        self::assertSelectorTextContains('h1', 'Tenants');
        $stored = self::getContainer()->get(Connection::class)->fetchAssociative('SELECT totp_secret, totp_root_key_id FROM platform_admins WHERE id = ?', [$admin->id()]);
        self::assertIsArray($stored);
        self::assertIsString($stored['totp_secret'] ?? null);
        self::assertStringNotContainsString($secret, $stored['totp_secret'], 'the secret is stored encrypted');
        self::assertIsString($stored['totp_root_key_id'] ?? null);

        // Next sign-in needs a code from the next time step (the setup used the current one).
        $this->client->submitForm('Sign out');
        $this->login($admin->username());
        self::assertResponseRedirects('/platform/login/code');
        $this->client->followRedirect();
        $this->client->submitForm('Verify', ['_code' => AccountFixtures::code($secret, 1)]);
        self::assertResponseRedirects('/platform');
        self::assertSame(['platform_admin.login.succeeded', 'platform_admin.second_factor.enabled', 'platform_admin.logout', 'platform_admin.login.succeeded'], $this->actions($admin));
    }

    public function testTenantLoginNamesAreRefusedHere(): void
    {
        $tenant = $this->fixtures->tenant();
        $this->fixtures->user($tenant);
        $this->login($tenant->prefix()->value.'\\jdoe');

        self::assertResponseRedirects('/platform/login');
        $this->client->followRedirect();
        self::assertSelectorTextContains('[role=alert]', 'Sign-in failed');
    }

    public function testPlatformSessionDoesNotOpenTenantPages(): void
    {
        $admin = $this->fixtures->admin();
        $this->fixtures->enableTotp($admin);
        $this->login($admin->username());
        self::assertResponseRedirects('/platform/login/code');

        $this->client->request('GET', '/account/second-factor');
        self::assertResponseRedirects('/login');
    }

    public function testPlatformAdministratorsChangeTheirPassword(): void
    {
        $admin = $this->fixtures->admin();
        $this->fixtures->enableTotp($admin);
        $this->client->loginUser(\Keystead\Identity\Security\AuthenticatedAccount::forPlatformAdmin(self::getContainer()->get(\Doctrine\ORM\EntityManagerInterface::class)->find(PlatformAdmin::class, $admin->id()) ?? self::fail()), 'platform');
        $crawler = $this->client->request('GET', '/platform/account/password');
        self::assertResponseIsSuccessful();
        self::assertSelectorExists('nav.subnav a[href="/platform/account/second-factor"]');

        $this->client->submit($crawler->selectButton('Change password')->form(['current_password' => 'wrong', 'new_password' => 'violet harbour lantern seven', 'new_password_repeat' => 'violet harbour lantern seven']));
        self::assertResponseStatusCodeSame(422);
        $this->client->submit($crawler->selectButton('Change password')->form(['current_password' => AccountFixtures::PASSWORD, 'new_password' => 'violet harbour lantern seven', 'new_password_repeat' => 'violet harbour lantern seven']));
        self::assertResponseRedirects('/platform/login');
        self::assertContains('platform_admin.password.changed', $this->actions($admin));
        self::assertContains('platform_admin.password.change_failed', $this->actions($admin));

        $this->client->request('GET', '/platform/tenants');
        self::assertResponseRedirects('/platform/login', message: 'signed out by the new security stamp');
    }

    private function login(string $username): void
    {
        $crawler = $this->client->request('GET', '/platform/login');
        $this->client->submit($crawler->selectButton('Sign in')->form(['_username' => $username, '_password' => AccountFixtures::PASSWORD]));
    }

    /**
     * @return list<string>
     */
    private function actions(PlatformAdmin $admin): array
    {
        return array_values(array_filter(self::getContainer()->get(Connection::class)->fetchFirstColumn(
            'SELECT action FROM platform_audit_events WHERE subject_id = ? ORDER BY sequence',
            [$admin->id()],
        ), \is_string(...)));
    }
}
