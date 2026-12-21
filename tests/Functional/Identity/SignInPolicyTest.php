<?php

declare(strict_types=1);

namespace Keystead\Tests\Functional\Identity;

use Doctrine\DBAL\Connection;
use Doctrine\ORM\EntityManagerInterface;
use Keystead\Admin\Http\SignInSettingsController;
use Keystead\Audit\Actor;
use Keystead\Identity\Account\TenantRole;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Command\AccountEmergencyCommand;
use Keystead\Identity\Command\TenantSignInCommand;
use Keystead\Identity\Security\AuthenticatedAccount;
use Keystead\Identity\Security\SignInPolicyRefused;
use Keystead\Identity\Security\SignInSettings;
use Keystead\Identity\Security\StepUp;
use Keystead\Identity\Security\TenantAccountProvider;
use Keystead\Identity\Security\TenantLoginAuthenticator;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\AuthSource;
use Keystead\Tenancy\Domain\SignInPolicy;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tenancy\TenantRepository;
use Keystead\Tests\Support\AccountFixtures;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Bundle\FrameworkBundle\Console\Application;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;

#[CoversClass(SignInSettings::class)]
#[CoversClass(SignInSettingsController::class)]
#[CoversClass(StepUp::class)]
#[CoversClass(TenantSignInCommand::class)]
#[CoversClass(AccountEmergencyCommand::class)]
#[CoversClass(TenantLoginAuthenticator::class)]
#[CoversClass(TenantAccountProvider::class)]
#[Group('database')]
final class SignInPolicyTest extends WebTestCase
{
    private KernelBrowser $client;
    private AccountFixtures $fixtures;
    private Tenant $tenant;

    protected function setUp(): void
    {
        $this->client = self::createClient([], ['HTTP_ACCEPT_LANGUAGE' => 'en', 'REMOTE_ADDR' => self::address()]);
        $this->fixtures = new AccountFixtures(self::getContainer());
        $this->tenant = $this->fixtures->tenant('SIGNIN');
    }

    protected function tearDown(): void
    {
        $this->fixtures->cleanUp();
        parent::tearDown();
    }

    public function testNewTenantsSignInLocally(): void
    {
        $policy = $this->tenant->signInPolicy();
        self::assertSame(AuthSource::Local, $policy->source);
        self::assertFalse($policy->extraLocalAccounts);
        self::assertFalse($policy->requireSecondFactor);
        self::assertSame(12, $policy->minPasswordLength);

        $this->fixtures->user($this->tenant);
        $this->login('jdoe');
        self::assertResponseRedirects('/');
    }

    public function testDirectoryTenantRefusesOrdinaryLocalAccountsWithoutCountingFailures(): void
    {
        $this->fixtures->user($this->tenant);
        $this->setSource('ldap');

        $this->login('jdoe');
        self::assertResponseRedirects('/login');
        $this->client->followRedirect();
        self::assertSelectorTextContains('[role=alert]', 'Sign-in failed', 'same message as a wrong password');
        self::assertSame(0, $this->failedLogins('jdoe'), 'not counted towards a lockout');
        self::assertSame(['local_sign_in_disabled'], $this->failureReasons());
    }

    public function testDirectoryTenantLetsEmergencyAdministratorsSignIn(): void
    {
        $admin = $this->fixtures->user($this->tenant, 'boss', TenantRole::TenantAdmin);
        $this->grantEmergency($admin);
        $this->setSource('active_directory');

        $this->login('boss');
        self::assertResponseRedirects('/account/second-factor', message: 'signed in, then sent to set up the second factor');
    }

    public function testExtraLocalAccountsCanBeAllowed(): void
    {
        $this->fixtures->user($this->tenant);
        $this->setSource('entra', extraLocalAccounts: true);

        $this->login('jdoe');
        self::assertResponseRedirects('/');
    }

    public function testRunningSessionEndsWhenThePolicyNoLongerAllowsIt(): void
    {
        $this->fixtures->user($this->tenant);
        $this->login('jdoe');
        self::assertResponseRedirects('/');
        $this->client->request('GET', '/vault/generator');
        self::assertResponseIsSuccessful();

        $this->setSource('ldap');
        $this->client->request('GET', '/vault/generator');
        self::assertResponseRedirects('/login');
    }

    public function testTenantCanRequireASecondFactorForEveryone(): void
    {
        $this->fixtures->user($this->tenant);
        $this->connection()->update('tenants', ['require_second_factor' => true], ['id' => $this->tenant->id()->value], ['require_second_factor' => 'boolean']);

        $this->login('jdoe');
        self::assertResponseRedirects('/account/second-factor');
        $this->client->request('GET', '/vault');
        self::assertResponseRedirects('/account/second-factor', message: 'nothing else before the second factor is set up');
    }

    public function testAdministratorChangesSettingsInTheWebInterface(): void
    {
        $admin = $this->fixtures->user($this->tenant, 'boss', TenantRole::TenantAdmin);
        [$secret] = $this->fixtures->enableTotp($admin, $this->tenant);
        $this->grantEmergency($admin);
        $this->signIn($admin);

        $crawler = $this->client->request('GET', '/settings/sign-in');
        self::assertResponseIsSuccessful();
        self::assertResponseHeaderSame('Cache-Control', 'no-store, private');
        self::assertSelectorTextContains('main', 'Local accounts only');
        self::assertSelectorTextContains('main', $this->tenant->prefix()->value.'\\boss');

        $this->client->submit($crawler->selectButton('Save')->form([
            'extra_local_accounts' => '1',
            'require_second_factor' => '1',
            'min_password_length' => '16',
            'code' => AccountFixtures::code($secret),
        ]));
        self::assertResponseRedirects('/settings/sign-in');
        $this->client->followRedirect();
        self::assertSelectorTextContains('[role=status]', 'saved');

        $policy = $this->reloadTenant()->signInPolicy();
        self::assertTrue($policy->extraLocalAccounts);
        self::assertTrue($policy->requireSecondFactor);
        self::assertSame(16, $policy->minPasswordLength);
        self::assertSame(AuthSource::Local, $policy->source, 'the source is not changed in the web interface');

        $row = $this->connection()->fetchAssociative("SELECT actor_type, actor_label FROM audit_events WHERE tenant_id = ? AND action = 'tenant.sign_in_policy_changed'", [$this->tenant->id()->value]);
        self::assertSame(['actor_type' => 'user', 'actor_label' => $this->tenant->prefix()->value.'\\boss'], $row);
        self::assertEquals(1, $this->connection()->fetchOne("SELECT COUNT(*) FROM platform_audit_events WHERE action = 'tenant.sign_in_policy_changed' AND subject_id = ?", [$this->tenant->id()->value]));
    }

    public function testSettingsFormRejectsBadInput(): void
    {
        $admin = $this->fixtures->user($this->tenant, 'boss', TenantRole::TenantAdmin);
        [$secret] = $this->fixtures->enableTotp($admin, $this->tenant);
        $this->signIn($admin);

        $crawler = $this->client->request('GET', '/settings/sign-in');
        $token = (string) $crawler->filter('form.item-form input[name=_csrf_token]')->attr('value');
        $this->client->request('POST', '/settings/sign-in', ['_csrf_token' => $token, 'min_password_length' => '8', 'code' => AccountFixtures::code($secret)]);
        self::assertResponseStatusCodeSame(422);
        self::assertSelectorTextContains('[role=alert]', 'from 12 to 128');
        $this->client->request('POST', '/settings/sign-in', ['_csrf_token' => 'forged', 'min_password_length' => '20', 'code' => AccountFixtures::code($secret)]);
        self::assertResponseStatusCodeSame(422);
        self::assertSame(12, $this->reloadTenant()->signInPolicy()->minPasswordLength);
    }

    public function testChangesNeedAFreshSecondFactorCode(): void
    {
        $admin = $this->fixtures->user($this->tenant, 'boss', TenantRole::TenantAdmin);
        [$secret] = $this->fixtures->enableTotp($admin, $this->tenant);
        $this->signIn($admin);
        $crawler = $this->client->request('GET', '/settings/sign-in');
        $token = (string) $crawler->filter('form.item-form input[name=_csrf_token]')->attr('value');

        foreach (['', '000000'] as $code) {
            $this->client->request('POST', '/settings/sign-in', ['_csrf_token' => $token, 'extra_local_accounts' => '1', 'min_password_length' => '12', 'code' => $code]);
            self::assertResponseStatusCodeSame(422);
            self::assertSelectorTextContains('[role=alert]', 'code is not valid');
        }
        self::assertFalse($this->reloadTenant()->signInPolicy()->extraLocalAccounts);
        self::assertCount(2, $this->connection()->fetchFirstColumn("SELECT id FROM audit_events WHERE tenant_id = ? AND action = 'step_up.failed'", [$this->tenant->id()->value]));

        $valid = AccountFixtures::code($secret);
        $this->client->request('POST', '/settings/sign-in', ['_csrf_token' => $token, 'extra_local_accounts' => '1', 'min_password_length' => '12', 'code' => $valid]);
        self::assertResponseRedirects('/settings/sign-in');
        self::assertTrue($this->reloadTenant()->signInPolicy()->extraLocalAccounts);

        // The confirmation lasts five minutes in this session: no further code.
        $crawler = $this->client->request('GET', '/settings/sign-in');
        self::assertCount(0, $crawler->filter('input[name=code]'));
        $this->client->request('POST', '/settings/sign-in', ['_csrf_token' => $token, 'min_password_length' => '14']);
        self::assertResponseRedirects('/settings/sign-in');
        self::assertSame(14, $this->reloadTenant()->signInPolicy()->minPasswordLength);

        // A new session needs a new code; the used one does not work again.
        $this->client->restart();
        $this->signIn($admin);
        $crawler = $this->client->request('GET', '/settings/sign-in');
        $token = (string) $crawler->filter('form.item-form input[name=_csrf_token]')->attr('value');
        $this->client->request('POST', '/settings/sign-in', ['_csrf_token' => $token, 'min_password_length' => '16', 'code' => $valid]);
        self::assertResponseStatusCodeSame(422, 'a code works only once');
    }

    public function testOnlyTenantAdministratorsSeeTheSettings(): void
    {
        $user = $this->fixtures->user($this->tenant);
        $this->signIn($user);
        $this->client->request('GET', '/settings/sign-in');
        self::assertResponseStatusCodeSame(403);
        $this->client->request('GET', '/vault');
        self::assertSelectorNotExists('a[href="/settings/sign-in"]');
    }

    public function testDirectoryTenantKeepsOneEmergencyAdministrator(): void
    {
        $admin = $this->fixtures->user($this->tenant, 'boss', TenantRole::TenantAdmin);
        $settings = self::getContainer()->get(SignInSettings::class);
        $this->setSource('ldap');

        try {
            $settings->change($this->reloadTenant(), static fn (SignInPolicy $p): SignInPolicy => $p->with(extraLocalAccounts: true), Actor::system('test'));
            self::fail('a directory tenant without emergency administrator was accepted');
        } catch (SignInPolicyRefused $e) {
            self::assertSame(SignInPolicyRefused::NO_EMERGENCY_ADMIN, $e->reason);
        }

        self::assertTrue($settings->setEmergencyAccess($this->reloadTenant(), $this->reloadUser($admin), true, Actor::system('test')));
        try {
            $settings->setEmergencyAccess($this->reloadTenant(), $this->reloadUser($admin), false, Actor::system('test'));
            self::fail('the last emergency administrator lost emergency access');
        } catch (SignInPolicyRefused $e) {
            self::assertSame(SignInPolicyRefused::NO_EMERGENCY_ADMIN, $e->reason);
        }

        $second = $this->fixtures->user($this->tenant, 'deputy', TenantRole::TenantAdmin);
        self::assertTrue($settings->setEmergencyAccess($this->reloadTenant(), $this->reloadUser($second), true, Actor::system('test')));
        self::assertTrue($settings->setEmergencyAccess($this->reloadTenant(), $this->reloadUser($admin), false, Actor::system('test')));
    }

    public function testDirectorySourcesAreNotAvailableYet(): void
    {
        $tester = $this->command('keystead:tenant:sign-in', ['prefix' => $this->tenant->prefix()->value, '--source' => 'ldap']);
        self::assertSame(Command::FAILURE, $tester->getStatusCode());
        self::assertStringContainsString('Configure a directory of this type', $tester->getDisplay());
        self::assertSame(AuthSource::Local, $this->reloadTenant()->signInPolicy()->source);
    }

    public function testSignInCommandShowsAndChangesSettings(): void
    {
        $prefix = $this->tenant->prefix()->value;
        $show = $this->command('keystead:tenant:sign-in', ['prefix' => $prefix]);
        self::assertSame(Command::SUCCESS, $show->getStatusCode());
        self::assertMatchesRegularExpression('/Source:\s+local/', $show->getDisplay());

        $change = $this->command('keystead:tenant:sign-in', ['prefix' => $prefix, '--require-second-factor' => 'on', '--min-password-length' => '20']);
        self::assertSame(Command::SUCCESS, $change->getStatusCode(), $change->getDisplay());
        self::assertStringContainsString('changed', $change->getDisplay());
        self::assertSame(20, $this->reloadTenant()->signInPolicy()->minPasswordLength);
        self::assertTrue($this->reloadTenant()->signInPolicy()->requireSecondFactor);

        foreach ([['--extra-local-accounts' => 'yes'], ['--min-password-length' => '11'], ['--min-password-length' => 'x'], ['--source' => 'kerberos']] as $bad) {
            self::assertSame(Command::INVALID, $this->command('keystead:tenant:sign-in', ['prefix' => $prefix] + $bad)->getStatusCode(), (string) json_encode($bad));
        }

        $create = new CommandTester(new Application(self::$kernel ?? self::bootKernel())->find('keystead:account:create'));
        $create->setInputs(['short password 1']);
        $create->execute(['login' => $prefix.'\\eve', '--password-stdin' => true]);
        self::assertSame(Command::INVALID, $create->getStatusCode());
        self::assertStringContainsString('at least 20 characters', $create->getDisplay());
    }

    public function testEmergencyCommand(): void
    {
        $this->fixtures->user($this->tenant, 'boss', TenantRole::TenantAdmin);
        $this->fixtures->user($this->tenant);
        $prefix = $this->tenant->prefix()->value;

        $on = $this->command('keystead:account:emergency', ['login' => $prefix.'\\boss', 'access' => 'on']);
        self::assertSame(Command::SUCCESS, $on->getStatusCode(), $on->getDisplay());
        self::assertStringContainsString('is now on', $on->getDisplay());
        self::assertSame(Command::INVALID, $this->command('keystead:account:emergency', ['login' => $prefix.'\\jdoe', 'access' => 'on'])->getStatusCode(), 'not for ordinary users');
        self::assertSame(Command::INVALID, $this->command('keystead:account:emergency', ['login' => $prefix.'\\boss', 'access' => 'maybe'])->getStatusCode());
        self::assertSame(Command::FAILURE, $this->command('keystead:account:emergency', ['login' => $prefix.'\\nobody', 'access' => 'on'])->getStatusCode());
        self::assertContains('account.emergency_access_granted', $this->connection()->fetchFirstColumn('SELECT action FROM audit_events WHERE tenant_id = ?', [$this->tenant->id()->value]));

        $create = new CommandTester(new Application(self::$kernel ?? self::bootKernel())->find('keystead:account:create'));
        $create->setInputs([AccountFixtures::PASSWORD]);
        $create->execute(['login' => $prefix.'\\helper', '--emergency' => true, '--password-stdin' => true]);
        self::assertSame(Command::INVALID, $create->getStatusCode(), '--emergency needs the tenant_admin role');
    }

    private function login(string $username): void
    {
        $crawler = $this->client->request('GET', '/login');
        $this->client->submit($crawler->selectButton('Sign in')->form(['_username' => $this->tenant->prefix()->value.'\\'.$username, '_password' => AccountFixtures::PASSWORD]));
    }

    private function signIn(TenantUser $user): void
    {
        $managed = $this->reloadUser($user);
        $this->client->loginUser(AuthenticatedAccount::forTenantUser($managed, $this->tenant->prefix()->value), 'main');
    }

    /**
     * Sets the source directly: directory sources cannot be chosen through
     * SignInSettings before their configuration exists.
     */
    private function setSource(string $source, bool $extraLocalAccounts = false): void
    {
        $this->connection()->update('tenants', ['auth_source' => $source, 'extra_local_accounts' => $extraLocalAccounts], ['id' => $this->tenant->id()->value], ['extra_local_accounts' => 'boolean']);
        self::getContainer()->get(EntityManagerInterface::class)->clear();
    }

    private function grantEmergency(TenantUser $user): void
    {
        $this->connection()->update('users', ['emergency_access' => true], ['id' => $user->id()], ['emergency_access' => 'boolean']);
    }

    private function reloadTenant(): Tenant
    {
        $em = self::getContainer()->get(EntityManagerInterface::class);
        $em->clear();
        $tenant = self::getContainer()->get(TenantRepository::class)->find($this->tenant->id());
        self::assertInstanceOf(Tenant::class, $tenant);

        return $tenant;
    }

    private function reloadUser(TenantUser $user): TenantUser
    {
        $em = self::getContainer()->get(EntityManagerInterface::class);
        $em->clear();
        $managed = self::getContainer()->get(TenantContext::class)->runAs($this->tenant->id(), static fn (): ?TenantUser => $em->find(TenantUser::class, $user->id()));
        self::assertInstanceOf(TenantUser::class, $managed);

        return $managed;
    }

    /**
     * @param array<string, string|bool> $input
     */
    private function command(string $name, array $input): CommandTester
    {
        $tester = new CommandTester(new Application(self::$kernel ?? self::bootKernel())->find($name));
        $tester->execute($input, ['interactive' => false]);

        return $tester;
    }

    private function connection(): Connection
    {
        return self::getContainer()->get(Connection::class);
    }

    private function failedLogins(string $username): int
    {
        $value = $this->connection()->fetchOne('SELECT failed_logins FROM users WHERE tenant_id = ? AND username_canonical = ?', [$this->tenant->id()->value, $username]);

        return is_numeric($value) ? (int) $value : -1;
    }

    /**
     * @return list<mixed>
     */
    private function failureReasons(): array
    {
        $reasons = [];
        foreach ($this->connection()->fetchFirstColumn("SELECT context FROM audit_events WHERE tenant_id = ? AND action = 'login.failed' ORDER BY sequence", [$this->tenant->id()->value]) as $context) {
            $decoded = \is_string($context) ? json_decode($context, true) : null;
            $reasons[] = \is_array($decoded) ? ($decoded['reason'] ?? null) : null;
        }

        return $reasons;
    }

    private static function address(): string
    {
        return '10.'.random_int(0, 255).'.'.random_int(0, 255).'.'.random_int(1, 254);
    }
}
