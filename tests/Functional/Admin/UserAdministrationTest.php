<?php

declare(strict_types=1);

namespace Keystead\Tests\Functional\Admin;

use Doctrine\DBAL\Connection;
use Doctrine\ORM\EntityManagerInterface;
use Keystead\Admin\Http\UserAdministrationController;
use Keystead\Identity\Account\TenantRole;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Account\UserAdministration;
use Keystead\Identity\Group\AdministratorGroup;
use Keystead\Identity\Http\ActivationController;
use Keystead\Identity\Http\PasswordController;
use Keystead\Identity\Security\AuthenticatedAccount;
use Keystead\Identity\Security\StepUp;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tests\Support\AccountFixtures;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\DomCrawler\Crawler;

#[CoversClass(UserAdministrationController::class)]
#[CoversClass(UserAdministration::class)]
#[CoversClass(ActivationController::class)]
#[CoversClass(PasswordController::class)]
#[CoversClass(StepUp::class)]
#[CoversClass(TenantUser::class)]
#[Group('database')]
final class UserAdministrationTest extends WebTestCase
{
    private const string NEW_PASSWORD = 'a brand new pass phrase';

    private KernelBrowser $client;
    private AccountFixtures $fixtures;
    private Tenant $tenant;
    private TenantUser $admin;
    private string $secret;

    protected function setUp(): void
    {
        $this->client = self::createClient([], ['HTTP_ACCEPT_LANGUAGE' => 'en', 'REMOTE_ADDR' => self::address()]);
        $this->fixtures = new AccountFixtures(self::getContainer());
        $this->tenant = $this->fixtures->tenant('USERS');
        $this->admin = $this->fixtures->user($this->tenant, 'boss', TenantRole::TenantAdmin);
        [$this->secret] = $this->fixtures->enableTotp($this->admin, $this->tenant);
    }

    protected function tearDown(): void
    {
        $this->fixtures->cleanUp();
        parent::tearDown();
    }

    public function testAdministratorCreatesAnAccountThatItsOwnerActivates(): void
    {
        $this->signIn($this->admin);
        $crawler = $this->client->request('GET', '/settings/users/new');
        self::assertResponseIsSuccessful();
        self::assertResponseHeaderSame('Cache-Control', 'no-store, private');
        // Turbo would drop the 200 response with the activation code.
        self::assertSame('false', $crawler->filter('main form.item-form')->attr('data-turbo'));

        $crawler = $this->client->submit($crawler->selectButton('Create account')->form([
            'username' => 'Alice',
            'display_name' => 'Alice Example',
            'role' => 'user',
            'code' => AccountFixtures::code($this->secret),
        ]));
        self::assertResponseIsSuccessful();
        self::assertSelectorTextContains('h1', 'Account created');
        $code = $crawler->filter('code.secret')->text();
        self::assertMatchesRegularExpression('/^[A-Z2-7]{4}(?:-[A-Z2-7]{4}){6}$/', $code);
        self::assertResponseHeaderSame('Cache-Control', 'no-store, private');

        $this->client->request('GET', '/settings/users');
        self::assertSelectorTextContains('table.users', $this->tenant->prefix()->value.'\\Alice');
        self::assertSelectorTextContains('table.users', 'Waiting for activation');
        self::assertSame('user', $this->connection()->fetchOne("SELECT actor_type FROM audit_events WHERE tenant_id = ? AND action = 'account.created'", [$this->tenant->id()->value]));

        // Before activation nobody can sign in, and attempts are not counted.
        $this->client = $this->freshClient();
        $this->login('alice', AccountFixtures::PASSWORD);
        self::assertResponseRedirects('/login');
        self::assertSame(0, $this->failedLogins('alice'));

        // Wrong code, unknown account, unknown tenant: one answer.
        $messages = [];
        foreach ([
            [$this->tenant->prefix()->value.'\\alice', 'AAAAA-AAAAA'],
            [$this->tenant->prefix()->value.'\\nobody', $code],
            ['NOSUCHTENANT\\alice', $code],
        ] as [$login, $tryCode]) {
            $this->client->setServerParameter('REMOTE_ADDR', self::address());
            $this->activate($login, $tryCode, self::NEW_PASSWORD, self::NEW_PASSWORD);
            self::assertResponseStatusCodeSame(422);
            $messages[] = $this->client->getCrawler()->filter('[role=alert]')->text();
        }
        self::assertCount(1, array_unique($messages));
        self::assertContains('account.activation_failed', $this->auditActions());

        $this->activate($this->tenant->prefix()->value.'\\alice', $code, self::NEW_PASSWORD, 'something else entirely');
        self::assertSelectorTextContains('[role=alert]', 'do not match');
        $this->activate($this->tenant->prefix()->value.'\\alice', $code, 'too short', 'too short');
        self::assertSelectorTextContains('[role=alert]', 'requirements');

        $this->activate($this->tenant->prefix()->value.'\\alice', strtolower($code), self::NEW_PASSWORD, self::NEW_PASSWORD);
        self::assertResponseRedirects('/login');
        $this->client->followRedirect();
        self::assertSelectorTextContains('[role=status]', 'Your account is active');
        self::assertContains('account.activated', $this->auditActions());

        $this->activate($this->tenant->prefix()->value.'\\alice', $code, 'yet another pass phrase', 'yet another pass phrase');
        self::assertResponseStatusCodeSame(422, 'the code works once');

        $this->login('alice', self::NEW_PASSWORD);
        self::assertResponseRedirects('/');
    }

    public function testChangesNeedARecentSecondFactorConfirmation(): void
    {
        $user = $this->fixtures->user($this->tenant);
        $this->signIn($this->admin);
        $crawler = $this->client->request('GET', '/settings/users/'.$user->id());
        $form = $crawler->filter('input[name=action][value=disable]')->closest('form');
        self::assertNotNull($form);
        self::assertCount(1, $form->filter('input[name=code]'), 'code field shown');

        $this->action($crawler, 'disable', ['code' => '000000']);
        self::assertResponseStatusCodeSame(422);
        self::assertSelectorTextContains('[role=alert]', 'code is not valid');
        self::assertTrue($this->reload($user)->isActive());

        $before = $this->client->getCookieJar()->get('MOCKSESSID')?->getValue();
        self::assertNotNull($before);
        $this->action($crawler, 'disable', ['code' => AccountFixtures::code($this->secret)]);
        self::assertResponseRedirects('/settings/users/'.$user->id());
        self::assertFalse($this->reload($user)->isActive());
        self::assertNotSame($before, $this->client->getCookieJar()->get('MOCKSESSID')?->getValue(), 'new session id after the confirmation');

        // Within five minutes no further code is needed (deleting always asks for a fresh one).
        $crawler = $this->client->request('GET', '/settings/users/'.$user->id());
        $enable = $crawler->filter('input[name=action][value=enable]')->closest('form');
        self::assertNotNull($enable);
        self::assertCount(0, $enable->filter('input[name=code]'));
        $this->action($crawler, 'enable');
        self::assertResponseRedirects('/settings/users/'.$user->id());
        self::assertTrue($this->reload($user)->isActive());
    }

    public function testDisablingEndsTheAccountsSessions(): void
    {
        $user = $this->fixtures->user($this->tenant);
        $this->login('jdoe', AccountFixtures::PASSWORD);
        $this->client->request('GET', '/vault/generator');
        self::assertResponseIsSuccessful();
        $userSession = $this->client->getCookieJar()->get('MOCKSESSID');
        self::assertNotNull($userSession);

        $this->client = $this->freshClient();
        $this->signIn($this->admin);
        $crawler = $this->client->request('GET', '/settings/users/'.$user->id());
        $this->action($crawler, 'disable', ['code' => AccountFixtures::code($this->secret)]);
        self::assertResponseRedirects();
        self::assertFalse($this->reload($user)->isActive());

        $this->client = $this->freshClient();
        $this->client->getCookieJar()->set($userSession);
        $this->client->request('GET', '/vault/generator');
        self::assertResponseRedirects('/login');
    }

    public function testRoleChangeMakesAnAdministratorWithSetupCode(): void
    {
        $user = $this->fixtures->user($this->tenant);
        $this->signIn($this->admin);
        $crawler = $this->client->request('GET', '/settings/users/'.$user->id());
        $crawler = $this->action($crawler, 'role', ['role' => 'tenant_admin', 'code' => AccountFixtures::code($this->secret)]);
        self::assertSelectorTextContains('h1', 'Role changed');
        self::assertMatchesRegularExpression('/^[A-Z2-7]{4}(?:-[A-Z2-7]{4}){6}$/', $crawler->filter('code.secret')->text(), 'the setup code is shown once');

        $reloaded = $this->reload($user);
        self::assertSame(TenantRole::TenantAdmin, $reloaded->role());
        self::assertTrue($reloaded->needsSetupCode(), 'the new administrator sets up the second factor with a code');
        self::assertTrue(self::getContainer()->get(TenantContext::class)->runAs($this->tenant->id(), fn (): bool => self::getContainer()->get(AdministratorGroup::class)->isMember($this->reload($user))));
        $context = $this->connection()->fetchOne("SELECT context FROM audit_events WHERE tenant_id = ? AND action = 'account.role_changed'", [$this->tenant->id()->value]);
        self::assertIsString($context);
        self::assertStringContainsString('"to":"tenant_admin"', $context);
    }

    public function testPasswordResetKeepsTheSecondFactor(): void
    {
        $user = $this->fixtures->user($this->tenant);
        [$userSecret] = $this->fixtures->enableTotp($user, $this->tenant);
        $this->signIn($this->admin);
        $crawler = $this->client->request('GET', '/settings/users/'.$user->id());
        $crawler = $this->action($crawler, 'reset_password', ['code' => AccountFixtures::code($this->secret)]);
        self::assertSelectorTextContains('h1', 'Password reset');
        $code = $crawler->filter('code.secret')->text();

        $this->client = $this->freshClient();
        $this->login('jdoe', AccountFixtures::PASSWORD);
        self::assertResponseRedirects('/login', message: 'the old password no longer works');

        $this->activate($this->tenant->prefix()->value.'\\jdoe', $code, self::NEW_PASSWORD, self::NEW_PASSWORD);
        self::assertResponseRedirects('/login');
        $this->login('jdoe', self::NEW_PASSWORD);
        self::assertResponseRedirects('/login/code', message: 'the second factor is still required');
        self::assertNotSame('', $userSecret);
    }

    public function testEmailAddressesAndSecurityNotices(): void
    {
        $this->signIn($this->admin);
        $crawler = $this->client->request('GET', '/settings/users/new');
        $form = $crawler->selectButton('Create account')->form(['username' => 'erin', 'email' => 'not an address', 'role' => 'user', 'code' => AccountFixtures::code($this->secret)]);
        $this->client->submit($form);
        self::assertResponseStatusCodeSame(422);
        self::assertSelectorTextContains('[role=alert]', 'valid e-mail address');
        $this->client->submit($form, ['email' => 'erin@example.test']);
        self::assertSelectorTextContains('h1', 'Account created');
        $erin = $this->userNamed('erin');
        self::assertSame('erin@example.test', $erin->email());

        // A reset by the administrator is announced to the owner.
        $crawler = $this->client->request('GET', '/settings/users/'.$erin->id());
        $this->action($crawler, 'reset_password');
        self::assertQueuedEmailCount(1);
        $mail = self::getMailerMessage();
        self::assertNotNull($mail);
        self::assertEmailAddressContains($mail, 'To', 'erin@example.test');
        self::assertEmailHeaderSame($mail, 'Subject', 'Keystead: Ihr Passwort wurde zurückgesetzt / Your password was reset');
        self::assertEmailTextBodyContains($mail, $this->tenant->prefix()->value.'\\boss');
        self::assertEmailTextBodyContains($mail, 'Konto: '.$this->tenant->prefix()->value.'\\erin');

        $crawler = $this->client->request('GET', '/settings/users/'.$erin->id());
        $this->action($crawler, 'email', ['email' => 'no address']);
        self::assertSelectorTextContains('[role=alert]', 'valid e-mail address');
        self::assertSame('erin@example.test', $this->reload($erin)->email(), 'unchanged');

        // Changing the address tells the new and the previous one.
        $crawler = $this->client->request('GET', '/settings/users/'.$erin->id());
        $this->action($crawler, 'email', ['email' => 'erin.new@example.test']);
        self::assertResponseRedirects('/settings/users/'.$erin->id());
        self::assertQueuedEmailCount(2);
        $to = array_map(static fn ($m): string => $m instanceof \Symfony\Component\Mime\Email ? ($m->getTo()[0] ?? null)?->getAddress() ?? '' : '', self::getMailerMessages());
        sort($to);
        self::assertSame(['erin.new@example.test', 'erin@example.test'], $to);
        self::assertSame('erin.new@example.test', $this->reload($erin)->email());
        self::assertContains('account.email_changed', $this->auditActions());
        $this->assertNoAddressInTheAuditLog('erin@example.test');
    }

    public function testSecondFactorResetAndUnlock(): void
    {
        $user = $this->fixtures->user($this->tenant);
        $this->fixtures->enableTotp($user, $this->tenant);
        $deputy = $this->fixtures->user($this->tenant, 'deputy', TenantRole::TenantAdmin);
        $this->fixtures->enableTotp($deputy, $this->tenant);
        $this->connection()->update('users', ['locked_until' => '2999-01-01 00:00:00', 'failed_logins' => 10], ['id' => $user->id()]);

        $this->signIn($this->admin);
        $crawler = $this->client->request('GET', '/settings/users/'.$user->id());
        $this->action($crawler, 'unlock', ['code' => AccountFixtures::code($this->secret)]);
        self::assertResponseRedirects();
        self::assertFalse($this->reload($user)->isLocked(new \DateTimeImmutable()));

        $crawler = $this->client->request('GET', '/settings/users/'.$user->id());
        $this->action($crawler, 'reset_second_factor');
        self::assertResponseRedirects('/settings/users/'.$user->id(), message: 'ordinary users get no setup code');
        self::assertFalse($this->reload($user)->hasSecondFactor());

        $crawler = $this->client->request('GET', '/settings/users/'.$deputy->id());
        $this->action($crawler, 'reset_second_factor');
        self::assertSelectorTextContains('h1', 'Two-step verification reset');
        self::assertSelectorExists('code.secret');
    }

    public function testAdministratorsDoNotChangeThemselvesAndKeepAnEmergencyAdministrator(): void
    {
        $this->signIn($this->admin);
        $crawler = $this->client->request('GET', '/settings/users/'.$this->admin->id());
        self::assertSelectorTextContains('main', 'cannot change your own account');
        self::assertCount(0, $crawler->filter('input[name=action]'));

        $deputy = $this->fixtures->user($this->tenant, 'deputy', TenantRole::TenantAdmin);
        $this->connection()->update('users', ['emergency_access' => true], ['id' => $deputy->id()], ['emergency_access' => 'boolean']);
        // The acting administrator signs in as an extra local account.
        $this->connection()->update('tenants', ['auth_source' => 'ldap', 'extra_local_accounts' => true], ['id' => $this->tenant->id()->value], ['extra_local_accounts' => 'boolean']);
        self::getContainer()->get(EntityManagerInterface::class)->clear();

        $crawler = $this->client->request('GET', '/settings/users/'.$deputy->id());
        $this->action($crawler, 'disable', ['code' => AccountFixtures::code($this->secret)]);
        self::assertResponseStatusCodeSame(422);
        self::assertSelectorTextContains('[role=alert]', 'emergency access');
        $crawler = $this->client->getCrawler();
        $this->action($crawler, 'role', ['role' => 'user']);
        self::assertResponseStatusCodeSame(422);
        self::assertTrue($this->reload($deputy)->isActive());
        self::assertSame(TenantRole::TenantAdmin, $this->reload($deputy)->role());

        $this->connection()->update('tenants', ['extra_local_accounts' => false], ['id' => $this->tenant->id()->value], ['extra_local_accounts' => 'boolean']);
        $this->connection()->update('users', ['emergency_access' => true], ['id' => $this->admin->id()], ['emergency_access' => 'boolean']);
        self::getContainer()->get(EntityManagerInterface::class)->clear();
        $crawler = $this->client->request('GET', '/settings/users/new');
        $this->client->submit($crawler->selectButton('Create account')->form(['username' => 'external', 'role' => 'user']));
        self::assertResponseStatusCodeSame(422);
        self::assertSelectorTextContains('[role=alert]', 'does not allow extra local accounts');
    }

    public function testAccessIsLimitedToTheTenantsAdministrators(): void
    {
        $user = $this->fixtures->user($this->tenant);
        $other = $this->fixtures->tenant('OTHER');
        $stranger = $this->fixtures->user($other, 'stranger');

        $this->signIn($user);
        $this->client->request('GET', '/settings/users');
        self::assertResponseStatusCodeSame(403);

        $this->client = $this->freshClient();
        $this->signIn($this->admin);
        $this->client->request('GET', '/settings/users/'.$stranger->id());
        self::assertResponseStatusCodeSame(404, 'accounts of other tenants do not exist here');
        $this->client->request('GET', '/settings/users/not-a-uuid');
        self::assertResponseStatusCodeSame(404);
        $this->client->request('GET', '/settings/users?q=jdo');
        self::assertSelectorTextContains('table.users', 'jdoe');
        self::assertSelectorTextNotContains('table.users', 'boss');
    }

    public function testContextWordsAndBreachedPasswordsAreRefused(): void
    {
        $this->fixtures->user($this->tenant, 'kim');
        $this->login('kim', AccountFixtures::PASSWORD);
        $crawler = $this->client->request('GET', '/account/password');
        foreach ([
            ['my keystead pass phrase one', 'the tenant or Keystead'],
            [$this->tenant->prefix()->value.' secret phrase one', 'the tenant or Keystead'],
            // Listed in tests/Fixtures/Password/breached-sha1.txt (KEYSTEAD_BREACHED_PASSWORDS in .env.test).
            ['correct horse battery staple test', 'known data breaches'],
        ] as [$new, $message]) {
            $this->client->submit($crawler->selectButton('Change password')->form(['current_password' => AccountFixtures::PASSWORD, 'new_password' => $new, 'new_password_repeat' => $new]));
            self::assertResponseStatusCodeSame(422);
            self::assertSelectorTextContains('[role=alert]', $message);
        }
    }

    public function testUsersChangeTheirOwnPassword(): void
    {
        $this->fixtures->user($this->tenant);
        $this->connection()->update('tenants', ['min_password_length' => 20], ['id' => $this->tenant->id()->value]);
        $this->login('jdoe', AccountFixtures::PASSWORD);
        $crawler = $this->client->request('GET', '/account/password');
        self::assertResponseIsSuccessful();
        self::assertSelectorTextContains('main', 'at least 20 characters');

        foreach ([
            ['wrong current password', self::NEW_PASSWORD, self::NEW_PASSWORD, 'not correct'],
            [AccountFixtures::PASSWORD, self::NEW_PASSWORD, 'a different new phrase', 'do not match'],
            [AccountFixtures::PASSWORD, AccountFixtures::PASSWORD, AccountFixtures::PASSWORD, 'must differ'],
            [AccountFixtures::PASSWORD, 'only sixteen chr', 'only sixteen chr', 'at least 20'],
        ] as [$current, $new, $repeat, $message]) {
            $this->client->submit($crawler->selectButton('Change password')->form(['current_password' => $current, 'new_password' => $new, 'new_password_repeat' => $repeat]));
            self::assertResponseStatusCodeSame(422);
            self::assertSelectorTextContains('[role=alert]', $message);
        }
        self::assertContains('password.change_failed', $this->auditActions());

        $this->client->submit($crawler->selectButton('Change password')->form(['current_password' => AccountFixtures::PASSWORD, 'new_password' => self::NEW_PASSWORD, 'new_password_repeat' => self::NEW_PASSWORD]));
        self::assertResponseRedirects('/login');
        $this->client->followRedirect();
        self::assertSelectorTextContains('[role=status]', 'password was changed');
        $this->client->request('GET', '/vault/generator');
        self::assertResponseRedirects('/login', message: 'signed out');
        self::assertContains('password.changed', $this->auditActions());

        $this->login('jdoe', AccountFixtures::PASSWORD);
        self::assertResponseRedirects('/login');
        $this->login('jdoe', self::NEW_PASSWORD);
        self::assertResponseRedirects('/');
    }

    /**
     * @param array<string, string> $values
     */
    private function action(Crawler $crawler, string $action, array $values = []): Crawler
    {
        $form = $crawler->filter('input[name=action][value='.$action.']')->closest('form');
        self::assertNotNull($form, $action);

        return $this->client->submit($form->form(), $values);
    }

    private function activate(string $login, string $code, string $password, string $repeat): void
    {
        $crawler = $this->client->request('GET', '/activate');
        $this->client->submit($crawler->selectButton('Activate')->form(['login' => $login, 'code' => $code, 'password' => $password, 'password_repeat' => $repeat]));
    }

    private function login(string $username, string $password): void
    {
        $crawler = $this->client->request('GET', '/login');
        $this->client->submit($crawler->selectButton('Sign in')->form(['_username' => $this->tenant->prefix()->value.'\\'.$username, '_password' => $password]));
    }

    private function signIn(TenantUser $user): void
    {
        $this->client->loginUser(AuthenticatedAccount::forTenantUser($this->reload($user), $this->tenant->prefix()->value), 'main');
    }

    /**
     * The same client without cookies: a new browser.
     */
    private function freshClient(): KernelBrowser
    {
        $this->client->restart();
        $this->client->setServerParameter('REMOTE_ADDR', self::address());

        return $this->client;
    }

    private function reload(TenantUser $user): TenantUser
    {
        $em = self::getContainer()->get(EntityManagerInterface::class);
        $em->clear();
        $tenantId = $user->tenantId();
        $managed = self::getContainer()->get(TenantContext::class)->runAs($tenantId, static fn (): ?TenantUser => $em->find(TenantUser::class, $user->id()));
        self::assertInstanceOf(TenantUser::class, $managed);

        return $managed;
    }

    private function userNamed(string $username): TenantUser
    {
        $em = self::getContainer()->get(EntityManagerInterface::class);
        $em->clear();
        $user = self::getContainer()->get(TenantContext::class)->runAs($this->tenant->id(), static fn (): ?TenantUser => $em->getRepository(TenantUser::class)->findOneBy(['usernameCanonical' => $username]));
        self::assertInstanceOf(TenantUser::class, $user);

        return $user;
    }

    private function assertNoAddressInTheAuditLog(string $address): void
    {
        self::assertEquals(0, $this->connection()->fetchOne('SELECT COUNT(*) FROM audit_events WHERE tenant_id = ? AND context LIKE ?', [$this->tenant->id()->value, '%'.$address.'%']));
    }

    private function connection(): Connection
    {
        return self::getContainer()->get(Connection::class);
    }

    /**
     * @return list<mixed>
     */
    private function auditActions(): array
    {
        return $this->connection()->fetchFirstColumn('SELECT action FROM audit_events WHERE tenant_id = ? ORDER BY sequence', [$this->tenant->id()->value]);
    }

    private function failedLogins(string $username): int
    {
        $value = $this->connection()->fetchOne('SELECT failed_logins FROM users WHERE tenant_id = ? AND username_canonical = ?', [$this->tenant->id()->value, $username]);

        return is_numeric($value) ? (int) $value : -1;
    }

    private static function address(): string
    {
        return '10.'.random_int(0, 255).'.'.random_int(0, 255).'.'.random_int(1, 254);
    }
}
