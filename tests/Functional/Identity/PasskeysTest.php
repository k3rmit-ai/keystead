<?php

declare(strict_types=1);

namespace Keystead\Tests\Functional\Identity;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Http\PasskeysController;
use Keystead\Identity\Passkey\Passkeys;
use Keystead\Identity\Security\AuthenticatedAccount;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tests\Support\AccountFixtures;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;

/**
 * The parts around the WebAuthn ceremony; the ceremony itself runs in the
 * browser test with a virtual authenticator (tests/browser/passkeys.spec.ts).
 */
#[CoversClass(PasskeysController::class)]
#[CoversClass(Passkeys::class)]
#[Group('database')]
final class PasskeysTest extends WebTestCase
{
    private KernelBrowser $client;
    private AccountFixtures $fixtures;
    private Tenant $tenant;
    private int $step = -1;

    protected function setUp(): void
    {
        $this->client = self::createClient([], ['HTTP_ACCEPT_LANGUAGE' => 'en']);
        $this->fixtures = new AccountFixtures(self::getContainer());
        $this->tenant = $this->fixtures->tenant('PASSKEYS');
    }

    protected function tearDown(): void
    {
        $this->fixtures->cleanUp();
        parent::tearDown();
    }

    public function testAccountsWithoutTotpAddNoPasskeys(): void
    {
        $this->signIn($this->fixtures->user($this->tenant, 'nototp'));
        $crawler = $this->client->request('GET', '/account/passkeys');
        self::assertResponseIsSuccessful();
        self::assertSelectorTextContains('main', 'Set up the authenticator app first');
        self::assertCount(0, $crawler->filter('[data-passkey-options-value]'));
        $this->client->request('POST', '/account/passkeys', ['_csrf_token' => 'x', 'code' => '123456', 'credential' => '{}']);
        self::assertResponseStatusCodeSame(422);
    }

    public function testAddingNeedsACurrentCodeAndAValidAnswer(): void
    {
        $user = $this->fixtures->user($this->tenant, 'alice');
        [$secret] = $this->fixtures->enableTotp($user, $this->tenant);
        $this->signIn($user);

        $crawler = $this->client->request('GET', '/account/passkeys');
        self::assertResponseHeaderSame('Cache-Control', 'no-store, private');
        $options = json_decode((string) $crawler->filter('form[data-passkey-options-value]')->attr('data-passkey-options-value'), true);
        self::assertIsArray($options);
        $rp = $options['rp'] ?? null;
        self::assertIsArray($rp);
        self::assertSame('localhost', $rp['id'] ?? null, 'relying party: the host while DEFAULT_URI is the default');
        self::assertIsString($options['challenge'] ?? null);
        self::assertGreaterThanOrEqual(43, \strlen($options['challenge']), '32 random bytes');
        self::assertSame('none', $options['attestation'] ?? null);
        $form = $crawler->filter('form[data-passkey-options-value]')->form();

        $this->client->submit($form, ['name' => 'Key', 'code' => '000000', 'credential' => '{"id":"x"}']);
        self::assertResponseStatusCodeSame(422);
        self::assertSelectorTextContains('[role=alert]', 'code is not valid');

        $form = $this->client->getCrawler()->filter('form[data-passkey-options-value]')->form();
        $this->client->submit($form, ['name' => 'Key', 'code' => AccountFixtures::code($secret, $this->step++), 'credential' => '{"id":"x","type":"public-key"}']);
        self::assertResponseStatusCodeSame(422);
        self::assertSelectorTextContains('[role=alert]', 'could not be added');
        self::assertSelectorTextContains('main', 'No passkeys yet');
    }

    public function testTheSecondStepOffersPasskeysOnlyWhenThereAreSome(): void
    {
        $user = $this->fixtures->user($this->tenant, 'bob');
        $this->fixtures->enableTotp($user, $this->tenant);
        $crawler = $this->client->request('GET', '/login');
        $this->client->submit($crawler->selectButton('Sign in')->form(['_username' => $this->tenant->prefix()->value.'\\bob', '_password' => AccountFixtures::PASSWORD]));
        self::assertResponseRedirects('/login/code');
        $crawler = $this->client->followRedirect();
        self::assertCount(0, $crawler->filter('[data-action="passkey#authenticate"]'));
        self::assertCount(1, $crawler->filter('input[name="_code"]'));

        // A forged passkey answer counts as a failed attempt.
        $this->client->request('POST', '/login/code', [
            '_csrf_token' => $crawler->filter('input[name="_csrf_token"]')->attr('value'),
            '_code' => '',
            '_passkey' => '{"id":"x","type":"public-key"}',
        ]);
        self::assertResponseRedirects('/login/code');
        self::assertEquals(1, self::getContainer()->get(\Doctrine\DBAL\Connection::class)->fetchOne('SELECT failed_logins FROM users WHERE id = ?', [$user->id()]));
    }

    public function testPasskeySignInLooksTheSameForEveryName(): void
    {
        $user = $this->fixtures->user($this->tenant, 'carol');
        $this->fixtures->enableTotp($user, $this->tenant);
        $shapes = [];
        foreach ([
            'unknown name' => $this->tenant->prefix()->value.'\\nobody',
            'unknown tenant' => 'NOSUCHTENANT\\carol',
            'tenant does not allow it' => $this->tenant->prefix()->value.'\\carol',
        ] as $case => $login) {
            $this->client->restart();
            $crawler = $this->client->request('GET', '/login');
            $this->client->submit($crawler->selectButton('Sign in with a passkey')->form(['_username' => $login]));
            self::assertResponseRedirects('/login/code', null, $case);
            $crawler = $this->client->followRedirect();
            self::assertCount(0, $crawler->filter('input[name="_code"]'), $case.': no code field');
            $options = json_decode((string) $crawler->filter('form[data-passkey-options-value]')->attr('data-passkey-options-value'), true);
            self::assertIsArray($options, $case);
            self::assertSame('required', $options['userVerification'] ?? null, $case);
            self::assertIsArray($options['allowCredentials'] ?? null, $case);
            self::assertNotEmpty($options['allowCredentials'], $case.': decoy credentials');
            $shapes[] = array_keys($options);

            // A forged answer fails like a wrong passkey and keeps the step.
            $this->client->request('POST', '/login/code', [
                '_csrf_token' => $crawler->filter('input[name="_csrf_token"]')->attr('value'),
                '_passkey' => '{"id":"x","type":"public-key"}',
            ]);
            self::assertResponseRedirects('/login/code', null, $case);
        }
        self::assertCount(1, array_unique(array_map('json_encode', $shapes)), 'same options for every case');
        self::assertEquals(0, self::getContainer()->get(\Doctrine\DBAL\Connection::class)->fetchOne('SELECT failed_logins FROM users WHERE id = ?', [$user->id()]), 'decoys count against no account');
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
