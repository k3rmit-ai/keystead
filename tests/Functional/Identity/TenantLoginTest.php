<?php

declare(strict_types=1);

namespace Keystead\Tests\Functional\Identity;

use Doctrine\DBAL\Connection;
use Doctrine\ORM\EntityManagerInterface;
use Keystead\Identity\Account\TenantRole;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Http\LoginController;
use Keystead\Identity\Http\SecondFactorController;
use Keystead\Identity\Security\AuthenticatedAccount;
use Keystead\Identity\Security\TenantAccountProvider;
use Keystead\Identity\Security\TenantLoginAuthenticator;
use Keystead\Identity\Security\TwoStepLoginAuthenticator;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tests\Support\AccountFixtures;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;

#[CoversClass(TwoStepLoginAuthenticator::class)]
#[CoversClass(TenantLoginAuthenticator::class)]
#[CoversClass(TenantAccountProvider::class)]
#[CoversClass(AuthenticatedAccount::class)]
#[CoversClass(LoginController::class)]
#[CoversClass(SecondFactorController::class)]
#[Group('database')]
final class TenantLoginTest extends WebTestCase
{
    private KernelBrowser $client;
    private AccountFixtures $fixtures;
    private Tenant $tenant;

    protected function setUp(): void
    {
        $this->client = self::createClient([], ['HTTP_ACCEPT_LANGUAGE' => 'en', 'REMOTE_ADDR' => self::address()]);
        $this->fixtures = new AccountFixtures(self::getContainer());
        $this->tenant = $this->fixtures->tenant();
    }

    protected function tearDown(): void
    {
        $this->fixtures->cleanUp();
        parent::tearDown();
    }

    public function testLoginPageIsServedInGermanAndEnglish(): void
    {
        $this->client->request('GET', '/login', server: ['HTTP_ACCEPT_LANGUAGE' => 'de']);
        self::assertResponseIsSuccessful();
        self::assertSelectorTextContains('h1', 'Anmelden');
        self::assertSelectorExists('input[name=_csrf_token]');
        self::assertResponseHeaderSame('Cache-Control', 'no-store, private');

        $this->client->request('GET', '/login');
        self::assertSelectorTextContains('h1', 'Sign in');
    }

    public function testSignInAndOut(): void
    {
        $this->fixtures->user($this->tenant);
        $this->client->request('GET', '/');
        $before = $this->client->getCookieJar()->get('MOCKSESSID')?->getValue();

        $this->login(strtolower($this->tenant->prefix()->value).'\\JDOE', AccountFixtures::PASSWORD);
        self::assertResponseRedirects('/');
        self::assertNotSame($before, $this->client->getCookieJar()->get('MOCKSESSID')?->getValue(), 'new session id after sign-in');

        $this->followRedirects();
        self::assertSelectorTextContains('.site-header', 'Signed in as '.$this->tenant->prefix()->value.'\\jdoe');
        self::assertSelectorTextContains('h1', 'My items', 'signed-in users land in their vault');
        self::assertSame(['login.succeeded'], $this->auditActions('login.%'));

        $this->client->submitForm('Sign out');
        self::assertResponseRedirects('/login');
        self::assertResponseHeaderSame('Clear-Site-Data', '"cookies", "storage"');
        $this->client->request('GET', '/');
        self::assertSelectorTextContains('main', 'Sign in');
        self::assertContains('session.logout', $this->auditActions('session.%'));
    }

    public function testWrongPasswordUnknownUserAndUnknownTenantLookTheSame(): void
    {
        $this->fixtures->user($this->tenant);
        $messages = [];
        foreach ([
            $this->tenant->prefix()->value.'\\jdoe' => 'wrong password 123',
            $this->tenant->prefix()->value.'\\nobody' => AccountFixtures::PASSWORD,
            'NOSUCHTENANT\\jdoe' => AccountFixtures::PASSWORD,
            'no-prefix' => AccountFixtures::PASSWORD,
        ] as $login => $password) {
            $this->client->setServerParameter('REMOTE_ADDR', self::address());
            $this->login($login, $password);
            self::assertResponseRedirects('/login');
            $this->client->followRedirect();
            $messages[] = trim($this->client->getCrawler()->filter('[role=alert]')->text());
        }

        self::assertCount(1, array_unique($messages), implode(' | ', $messages));
        self::assertStringContainsString('Sign-in failed', $messages[0]);
        // Only the failure of the known account is audited (unknown names cost no extra time).
        self::assertSame(['login.failed'], $this->auditActions('login.%'));
        self::assertSame(1, $this->failedLogins('jdoe'));
    }

    public function testCsrfTokenIsRequired(): void
    {
        $this->fixtures->user($this->tenant);
        $this->client->request('POST', '/login', ['_username' => $this->tenant->prefix()->value.'\\jdoe', '_password' => AccountFixtures::PASSWORD, '_csrf_token' => 'forged']);

        self::assertResponseRedirects('/login');
        $this->client->request('GET', '/');
        self::assertSelectorNotExists('form.logout');
    }

    public function testForgedRequestDoesNotStartASecondStepOrCountAsFailure(): void
    {
        $user = $this->fixtures->user($this->tenant);
        $this->fixtures->enableTotp($user, $this->tenant);

        $this->client->request('POST', '/login', ['_username' => $this->tenant->prefix()->value.'\\jdoe', '_password' => AccountFixtures::PASSWORD, '_csrf_token' => 'forged']);
        self::assertResponseRedirects('/login');
        $this->client->request('GET', '/login/code');
        self::assertResponseRedirects('/login', null, 'no pending second step');
        self::assertSame(0, $this->failedLogins('jdoe'));
    }

    public function testSignedInSessionCannotSignInToAnotherTenant(): void
    {
        $this->fixtures->user($this->tenant);
        $other = $this->fixtures->tenant('OTHER');
        $this->fixtures->user($other);
        $this->login($this->tenant->prefix()->value.'\\jdoe', AccountFixtures::PASSWORD);

        $this->login($other->prefix()->value.'\\jdoe', AccountFixtures::PASSWORD);
        self::assertResponseRedirects('/login', null, 'a normal failure, not a server error');
    }

    public function testResettingTheSecondFactorEndsSessions(): void
    {
        $this->fixtures->user($this->tenant);
        $this->login($this->tenant->prefix()->value.'\\jdoe', AccountFixtures::PASSWORD);
        $this->console('keystead:account:recover', ['login' => $this->tenant->prefix()->value.'\\jdoe', '--reset-second-factor' => true]);

        $this->client->request('GET', '/');
        self::assertSelectorNotExists('form.logout');
    }

    public function testAdministratorsNeedTheSetupCodeFromTheCommandLine(): void
    {
        $application = new \Symfony\Bundle\FrameworkBundle\Console\Application(self::$kernel ?? self::bootKernel());
        $tester = new \Symfony\Component\Console\Tester\CommandTester($application->find('keystead:account:create'));
        $tester->setInputs([AccountFixtures::PASSWORD]);
        self::assertSame(0, $tester->execute(['login' => $this->tenant->prefix()->value.'\\boss', '--role' => 'tenant_admin', '--password-stdin' => true]));
        self::assertSame(1, preg_match('/Setup code .*: ([A-Z2-7]{4}(?:-[A-Z2-7]{4}){6})/', $tester->getDisplay(), $m), $tester->getDisplay());
        $setupCode = $m[1];

        $this->login($this->tenant->prefix()->value.'\\boss', AccountFixtures::PASSWORD);
        $crawler = $this->client->request('GET', '/account/second-factor');
        $secret = str_replace(' ', '', $crawler->filter('code.secret')->text());

        $this->client->submitForm('Turn on', ['_setup_code' => 'AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA', '_code' => AccountFixtures::code($secret)]);
        self::assertSelectorTextContains('[role=alert]', 'setup code');
        self::assertSame($secret, str_replace(' ', '', $this->client->getCrawler()->filter('code.secret')->text()), 'same secret kept');

        $this->client->submitForm('Turn on', ['_setup_code' => strtolower($setupCode), '_code' => AccountFixtures::code($secret)]);
        self::assertSelectorCount(10, 'ol.recovery-codes li');
    }

    public function testSettingUpWithoutASetupCodeNeedsAFreshSignIn(): void
    {
        $this->fixtures->user($this->tenant);
        $this->login($this->tenant->prefix()->value.'\\jdoe', AccountFixtures::PASSWORD);
        $this->client->request('GET', '/account/second-factor');
        self::assertResponseIsSuccessful('right after signing in');

        // The same session, eleven minutes after signing in.
        $session = $this->client->getRequest()->getSession();
        $session->set('_keystead_signed_in_at', time() - 660);
        $session->set('_keystead_last_seen', time());
        $session->save();
        $this->client->request('GET', '/account/second-factor');
        self::assertResponseRedirects('/login');
        $this->client->followRedirect();
        self::assertSelectorTextContains('[role=alert]', 'sign in again');
        self::assertSelectorNotExists('form.logout', 'signed out');
    }

    public function testSetupAttemptsAreThrottled(): void
    {
        $this->fixtures->user($this->tenant);
        $this->login($this->tenant->prefix()->value.'\\jdoe', AccountFixtures::PASSWORD);
        $this->client->request('GET', '/account/second-factor');
        for ($i = 0; $i < 6; ++$i) {
            $this->client->submitForm('Turn on', ['_code' => '000000']);
        }
        self::assertSelectorTextContains('[role=alert]', 'Too many attempts');
    }

    public function testRepeatedAttemptsAreThrottled(): void
    {
        $this->fixtures->user($this->tenant);
        for ($i = 0; $i < 5; ++$i) {
            $this->login($this->tenant->prefix()->value.'\\jdoe', 'wrong password '.$i);
        }
        $this->login($this->tenant->prefix()->value.'\\jdoe', AccountFixtures::PASSWORD);
        $this->client->followRedirect();

        self::assertSelectorTextContains('[role=alert]', 'Too many attempts');
        self::assertSelectorNotExists('form.logout');
    }

    public function testOnlyFailuresCountAgainstTheAddress(): void
    {
        $this->fixtures->user($this->tenant);
        $address = self::address();
        $this->client->setServerParameter('REMOTE_ADDR', $address);
        // A busy company address: one failure left in the window.
        $limiter = self::getContainer()->get('limiter.keystead_login_address')->create($address);
        $limiter->consume($limiter->consume(0)->getRemainingTokens() - 1);

        $this->login($this->tenant->prefix()->value.'\\jdoe', AccountFixtures::PASSWORD);
        self::assertResponseRedirects('/', null, 'a successful sign-in does not use up the address');

        $this->client->restart();
        $this->client->setServerParameter('REMOTE_ADDR', $address);
        $this->login($this->tenant->prefix()->value.'\\jdoe', 'wrong password');
        self::assertResponseRedirects('/login');
        $this->client->restart();
        $this->client->setServerParameter('REMOTE_ADDR', $address);
        $this->login($this->tenant->prefix()->value.'\\jdoe', AccountFixtures::PASSWORD);
        $this->client->followRedirect();
        self::assertSelectorTextContains('[role=alert]', 'Too many attempts');
    }

    public function testTheOwnerIsToldAboutSignInsAfterFailuresAndLocks(): void
    {
        $user = $this->fixtures->user($this->tenant);
        self::getContainer()->get(TenantContext::class)->runAs($this->tenant->id(), static function () use ($user): void {
            $em = self::getContainer()->get(EntityManagerInterface::class);
            $managed = $em->find(TenantUser::class, $user->id());
            self::assertNotNull($managed);
            $managed->changeEmail('jdoe@example.test');
            $em->flush();
        });
        for ($i = 0; $i < 2; ++$i) {
            $this->client->setServerParameter('REMOTE_ADDR', self::address());
            $this->login($this->tenant->prefix()->value.'\\jdoe', 'wrong password '.$i);
        }
        self::assertQueuedEmailCount(0, message: 'failures alone send nothing');
        $this->client->setServerParameter('REMOTE_ADDR', self::address());
        $this->login($this->tenant->prefix()->value.'\\jdoe', AccountFixtures::PASSWORD);
        self::assertQueuedEmailCount(1);
        $mail = self::getMailerMessage();
        self::assertNotNull($mail);
        self::assertEmailHeaderSame($mail, 'Subject', 'Keystead: Anmeldung nach Fehlversuchen / Sign-in after failed attempts');
        self::assertEmailTextBodyContains($mail, 'after 2 failed attempts');
        self::assertEmailTextBodyNotContains($mail, AccountFixtures::PASSWORD);

        // A clean sign-in sends nothing.
        $this->client->restart();
        $this->login($this->tenant->prefix()->value.'\\jdoe', AccountFixtures::PASSWORD);
        self::assertQueuedEmailCount(0);

        // The lock after ten failures is announced.
        for ($i = 0; $i < 10; ++$i) {
            $this->client->setServerParameter('REMOTE_ADDR', self::address());
            $this->login($this->tenant->prefix()->value.'\\jdoe', 'wrong again '.$i);
        }
        $subjects = array_map(static fn ($m): string => $m instanceof \Symfony\Component\Mime\Email ? (string) $m->getSubject() : '', self::getMailerMessages());
        self::assertContains('Keystead: Ihr Konto wurde gesperrt / Your account was locked', $subjects);
    }

    public function testAccountIsLockedAfterTenFailures(): void
    {
        $this->fixtures->user($this->tenant);
        for ($i = 0; $i < 10; ++$i) {
            $this->client->setServerParameter('REMOTE_ADDR', self::address());
            $this->login($this->tenant->prefix()->value.'\\jdoe', 'wrong password '.$i);
        }
        $this->client->setServerParameter('REMOTE_ADDR', self::address());
        $this->login($this->tenant->prefix()->value.'\\jdoe', AccountFixtures::PASSWORD);
        self::assertResponseRedirects('/login', null, 'the right password does not open a locked account');
        self::assertContains('account.locked', $this->auditActions('account.%'));

        $this->console('keystead:account:recover', ['login' => $this->tenant->prefix()->value.'\\jdoe', '--unlock' => true]);
        $this->client->setServerParameter('REMOTE_ADDR', self::address());
        $this->login($this->tenant->prefix()->value.'\\jdoe', AccountFixtures::PASSWORD);
        self::assertResponseRedirects('/');
    }

    public function testSecondFactorWithReplayProtection(): void
    {
        $user = $this->fixtures->user($this->tenant);
        [$secret] = $this->fixtures->enableTotp($user, $this->tenant);
        $code = AccountFixtures::code($secret);

        $this->login($this->tenant->prefix()->value.'\\jdoe', AccountFixtures::PASSWORD);
        self::assertResponseRedirects('/login/code');
        $this->client->followRedirect();
        self::assertSelectorExists('input[name=_code]');

        $this->client->submitForm('Verify', ['_code' => '000000' === $code ? '111111' : '000000']);
        self::assertResponseRedirects('/login/code');
        $this->client->followRedirect();
        self::assertSelectorTextContains('[role=alert]', 'Sign-in failed');

        $this->client->submitForm('Verify', ['_code' => $code]);
        self::assertResponseRedirects('/');
        $this->followRedirects();
        self::assertSelectorExists('form.logout');

        // The same code cannot be used again.
        $this->client->submitForm('Sign out');
        $this->client->setServerParameter('REMOTE_ADDR', self::address());
        $this->login($this->tenant->prefix()->value.'\\jdoe', AccountFixtures::PASSWORD);
        $this->client->followRedirect();
        $this->client->submitForm('Verify', ['_code' => $code]);
        self::assertResponseRedirects('/login/code');
    }

    public function testRecoveryCodeWorksOnce(): void
    {
        $user = $this->fixtures->user($this->tenant);
        [, $codes] = $this->fixtures->enableTotp($user, $this->tenant);

        $this->login($this->tenant->prefix()->value.'\\jdoe', AccountFixtures::PASSWORD);
        $this->client->followRedirect();
        $first = $codes[0] ?? self::fail('no recovery code');
        $this->client->submitForm('Verify', ['_code' => strtolower($first)]);
        self::assertResponseRedirects('/');
        self::assertContains('recovery_code.used', $this->auditActions('recovery_code.%'));
        $this->followRedirects();
        $this->client->submitForm('Sign out');
        $this->client->setServerParameter('REMOTE_ADDR', self::address());
        $this->login($this->tenant->prefix()->value.'\\jdoe', AccountFixtures::PASSWORD);
        $this->client->followRedirect();
        $this->client->submitForm('Verify', ['_code' => $first]);
        self::assertResponseRedirects('/login/code');
    }

    public function testCodePageNeedsAPasswordStepFirst(): void
    {
        $this->client->request('GET', '/login/code');
        self::assertResponseRedirects('/login');

        $this->client->request('POST', '/login/code', ['_code' => '123456']);
        self::assertResponseRedirects('/login');
    }

    public function testTenantAdminMustSetUpTheSecondFactor(): void
    {
        $this->fixtures->user($this->tenant, 'admin', TenantRole::TenantAdmin);
        $this->login($this->tenant->prefix()->value.'\\admin', AccountFixtures::PASSWORD);
        self::assertResponseRedirects('/account/second-factor');

        $this->client->request('GET', '/');
        self::assertResponseRedirects('/account/second-factor', null, 'nothing else is reachable before setup');

        $crawler = $this->client->request('GET', '/account/second-factor');
        self::assertSelectorExists('figure.qr svg');
        $secret = str_replace(' ', '', $crawler->filter('code.secret')->text());

        $this->client->submitForm('Turn on', ['_code' => '000000' === AccountFixtures::code($secret) ? '111111' : '000000']);
        self::assertSelectorTextContains('[role=alert]', 'not right');

        $this->client->submitForm('Turn on', ['_code' => AccountFixtures::code($secret)]);
        self::assertResponseIsSuccessful();
        self::assertSelectorCount(10, 'ol.recovery-codes li');
        self::assertResponseHeaderSame('Cache-Control', 'no-store, private');
        self::assertContains('second_factor.enabled', $this->auditActions('second_factor.%'));

        $this->client->request('GET', '/');
        self::assertResponseRedirects('/vault', null, 'the vault is reachable after setup');
        $this->client->request('GET', '/account/second-factor');
        self::assertSelectorTextContains('main', 'is on');
    }

    public function testDisablingTheTenantEndsTheSession(): void
    {
        $this->fixtures->user($this->tenant);
        $this->login($this->tenant->prefix()->value.'\\jdoe', AccountFixtures::PASSWORD);
        self::getContainer()->get(Connection::class)->update('tenants', ['status' => 'disabled'], ['id' => $this->tenant->id()->value]);

        $this->client->request('GET', '/');
        self::assertSelectorNotExists('form.logout');
    }

    public function testChangingThePasswordEndsOtherSessions(): void
    {
        $this->fixtures->user($this->tenant);
        $this->login($this->tenant->prefix()->value.'\\jdoe', AccountFixtures::PASSWORD);
        $container = self::getContainer();
        $container->get(TenantContext::class)->runAs($this->tenant->id(), static function () use ($container): void {
            $em = $container->get(EntityManagerInterface::class);
            $user = $em->getRepository(TenantUser::class)->findOneBy(['usernameCanonical' => 'jdoe']);
            self::assertInstanceOf(TenantUser::class, $user);
            $user->changePassword(password_hash('another password', \PASSWORD_ARGON2ID), new \DateTimeImmutable());
            $em->flush();
        });

        $this->client->request('GET', '/');
        self::assertSelectorNotExists('form.logout');
    }

    public function testTenantSessionDoesNotOpenThePlatform(): void
    {
        $this->fixtures->user($this->tenant);
        $this->login($this->tenant->prefix()->value.'\\jdoe', AccountFixtures::PASSWORD);

        $this->client->request('GET', '/platform');
        self::assertResponseRedirects('/platform/login');
    }

    public function testSameUserNameInAnotherTenantIsSeparate(): void
    {
        $this->fixtures->user($this->tenant);
        $other = $this->fixtures->tenant('OTHER');
        $this->login($other->prefix()->value.'\\jdoe', AccountFixtures::PASSWORD);

        self::assertResponseRedirects('/login');
    }

    private function followRedirects(): void
    {
        for ($i = 0; $i < 5 && $this->client->getResponse()->isRedirection(); ++$i) {
            $this->client->followRedirect();
        }
    }

    private function login(string $username, string $password): void
    {
        $crawler = $this->client->request('GET', '/login');
        $this->client->submit($crawler->selectButton('Sign in')->form(['_username' => $username, '_password' => $password]));
    }

    /**
     * @return list<string>
     */
    private function auditActions(string $like): array
    {
        return array_values(array_filter(self::getContainer()->get(Connection::class)->fetchFirstColumn(
            'SELECT action FROM audit_events WHERE tenant_id = ? AND action LIKE ? ORDER BY sequence',
            [$this->tenant->id()->value, $like],
        ), \is_string(...)));
    }

    private function failedLogins(string $username): int
    {
        $value = self::getContainer()->get(Connection::class)->fetchOne('SELECT failed_logins FROM users WHERE tenant_id = ? AND username_canonical = ?', [$this->tenant->id()->value, $username]);

        return is_numeric($value) ? (int) $value : -1;
    }

    /**
     * @param array<string, string|bool> $input
     */
    private function console(string $command, array $input): void
    {
        $application = new \Symfony\Bundle\FrameworkBundle\Console\Application(self::$kernel ?? self::bootKernel());
        $tester = new \Symfony\Component\Console\Tester\CommandTester($application->find($command));
        self::assertSame(0, $tester->execute($input), $tester->getDisplay());
    }

    private static function address(): string
    {
        return '10.'.random_int(0, 255).'.'.random_int(0, 255).'.'.random_int(1, 254);
    }
}
