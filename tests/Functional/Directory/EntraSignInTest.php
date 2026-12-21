<?php

declare(strict_types=1);

namespace Keystead\Tests\Functional\Directory;

use Doctrine\DBAL\Connection;
use Doctrine\ORM\EntityManagerInterface;
use Keystead\Audit\Actor;
use Keystead\Directory\Command\EntraConfigureCommand;
use Keystead\Directory\Command\EntraTestCommand;
use Keystead\Directory\DirectoryRouter;
use Keystead\Directory\Domain\DirectoryGroup;
use Keystead\Directory\Domain\DirectoryGroupMapping;
use Keystead\Directory\Domain\EntraCloud;
use Keystead\Directory\Domain\EntraConnection;
use Keystead\Directory\Entra\EntraClient;
use Keystead\Directory\Entra\EntraConnections;
use Keystead\Directory\Entra\EntraDirectory;
use Keystead\Directory\Entra\EntraSignIn;
use Keystead\Directory\Entra\IdTokenValidator;
use Keystead\Directory\Http\EntraLoginController;
use Keystead\Identity\Account\AccountOrigin;
use Keystead\Identity\Account\TenantRole;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Security\TenantLoginAuthenticator;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tests\Support\AccountFixtures;
use Keystead\Tests\Support\FakeEntra;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Bundle\FrameworkBundle\Console\Application;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;

/**
 * Sign-in with Microsoft Entra ID against a simulated Entra ID (ADR 0026),
 * including the attacks the plan names: wrong signature, foreign tenant,
 * wrong audience, reused state or nonce, expired token, tenant change in
 * the middle of a sign-in.
 */
#[CoversClass(EntraSignIn::class)]
#[CoversClass(EntraClient::class)]
#[CoversClass(IdTokenValidator::class)]
#[CoversClass(EntraDirectory::class)]
#[CoversClass(EntraConnections::class)]
#[CoversClass(EntraConnection::class)]
#[CoversClass(EntraLoginController::class)]
#[CoversClass(DirectoryRouter::class)]
#[CoversClass(TenantLoginAuthenticator::class)]
#[CoversClass(EntraConfigureCommand::class)]
#[CoversClass(EntraTestCommand::class)]
#[Group('database')]
final class EntraSignInTest extends WebTestCase
{
    private const string ENTRA_TENANT = '11111111-2222-4333-8444-555555555555';
    private const string CLIENT_ID = '66666666-7777-4888-8999-aaaaaaaaaaaa';
    private const string ALICE = 'aaaaaaaa-0000-4000-8000-000000000001';
    private const string GROUP = 'bbbbbbbb-0000-4000-8000-000000000002';

    private KernelBrowser $client;
    private AccountFixtures $fixtures;
    private Tenant $tenant;

    protected function setUp(): void
    {
        FakeEntra::reset();
        $this->client = self::createClient([], ['HTTP_ACCEPT_LANGUAGE' => 'en', 'REMOTE_ADDR' => self::address()]);
        // Signing keys of an earlier run (another test key) are cached.
        self::getContainer()->get('cache.app')->clear();
        $this->fixtures = new AccountFixtures(self::getContainer());
        $this->tenant = $this->fixtures->tenant('ENTRA');
        $this->inTenant(function (): void {
            $connections = self::getContainer()->get(EntraConnections::class);
            $connection = new EntraConnection($this->tenant->id(), self::ENTRA_TENANT, self::CLIENT_ID, EntraCloud::Global, new \DateTimeImmutable());
            $connections->useSecret($connection, FakeEntra::SECRET, new \DateTimeImmutable('+1 year'));
            $connections->save($connection, Actor::system('test'), true);
        });
        $this->useSource('entra');
        FakeEntra::user(self::ALICE, true, [self::GROUP]);
    }

    protected function tearDown(): void
    {
        $this->fixtures->cleanUp();
        FakeEntra::reset();
        parent::tearDown();
    }

    public function testSignInCreatesTheAccountByObjectId(): void
    {
        $flow = $this->start();
        self::assertSame('login.microsoftonline.com', $flow['host']);
        self::assertSame('/'.self::ENTRA_TENANT.'/oauth2/v2.0/authorize', $flow['path']);
        self::assertSame(self::CLIENT_ID, $flow['query']['client_id']);
        self::assertSame('S256', $flow['query']['code_challenge_method']);
        self::assertSame('http://localhost/login/entra/callback', $flow['query']['redirect_uri']);

        $this->finish($flow, $this->claims($flow));
        self::assertResponseRedirects('/');
        $alice = $this->user('alice@contoso.test');
        self::assertSame(AccountOrigin::Directory, $alice->origin());
        self::assertSame(self::ALICE, $alice->externalId());
        self::assertSame('Alice Contoso', $alice->displayName());
        self::assertContains('login.succeeded', $this->auditActions());
        self::assertStringContainsString('"method":"entra"', $this->scalar("SELECT context FROM audit_events WHERE tenant_id = ? AND action = 'login.succeeded'"));

        $this->client->request('GET', '/vault/generator');
        self::assertResponseIsSuccessful('the session works');

        // A renamed person keeps the account (the object id stays).
        $this->client->restart();
        $flow = $this->start();
        $this->finish($flow, ['preferred_username' => 'alice.new@contoso.test'] + $this->claims($flow));
        self::assertResponseRedirects('/');
        self::assertSame($alice->id(), $this->user('alice.new@contoso.test')->id());
    }

    /**
     * @return iterable<string, array{array<string, mixed>, array<string, mixed>}>
     */
    public static function forgedTokens(): iterable
    {
        yield 'signed by another key' => [[], ['sign_with' => 'other']];
        yield 'HMAC with a guessed secret' => [[], ['sign_with' => 'hmac']];
        yield 'no signature (alg none)' => [[], ['sign_with' => 'none']];
        yield 'another Entra tenant' => [['tid' => '99999999-2222-4333-8444-555555555555'], []];
        yield 'another issuer' => [['iss' => 'https://login.microsoftonline.com/99999999-2222-4333-8444-555555555555/v2.0'], []];
        yield 'another app' => [['aud' => '99999999-7777-4888-8999-aaaaaaaaaaaa'], []];
        yield 'expired' => [['exp' => time() - 600, 'iat' => time() - 4200], []];
        yield 'not yet valid' => [['nbf' => time() + 900], []];
        yield 'another nonce' => [['nonce' => 'replayed-nonce'], []];
        yield 'no object id' => [['oid' => null], []];
    }

    /**
     * @param array<string, mixed> $override
     * @param array<string, mixed> $header
     */
    #[DataProvider('forgedTokens')]
    public function testForgedOrForeignTokensAreRefused(array $override, array $header): void
    {
        $flow = $this->start();
        $this->finish($flow, array_filter($override + $this->claims($flow), static fn (mixed $v): bool => null !== $v), $header);
        self::assertResponseRedirects('/login');
        self::assertSame(0, (int) $this->scalar('SELECT COUNT(*) FROM users WHERE tenant_id = ?'), 'no account');
        self::assertContains('login.failed', $this->auditActions());
    }

    public function testStatesWorkOnceAndOnlyInTheirOwnSession(): void
    {
        $flow = $this->start();
        $claims = $this->claims($flow);
        $this->finish($flow, $claims);
        self::assertResponseRedirects('/');

        // The same redirect again (replay): refused.
        $this->client->getCookieJar()->clear();
        $this->finish($flow, $claims);
        self::assertResponseRedirects('/login');

        // A state started in another browser: refused.
        $other = $this->start();
        $this->client->getCookieJar()->clear();
        $this->finish($other, $this->claims($other));
        self::assertResponseRedirects('/login');

        // A wrong PKCE verifier (another flow's challenge) or code: refused.
        $this->client->restart();
        $flow = $this->start();
        FakeEntra::nextSignIn($this->claims($flow), 'some-other-challenge');
        $this->client->request('GET', '/login/entra/callback', ['state' => $flow['query']['state'], 'code' => FakeEntra::CODE]);
        self::assertResponseRedirects('/login');
    }

    public function testATenantChangeInTheMiddleEndsTheSignIn(): void
    {
        $flow = $this->start();
        $this->useSource('local');
        $this->finish($flow, $this->claims($flow));
        self::assertResponseRedirects('/login');

        $this->useSource('entra');
        $flow = $this->start();
        $this->connection()->update('entra_connections', ['updated_at' => '2030-01-01 00:00:00'], ['tenant_id' => $this->tenant->id()->value]);
        $this->finish($flow, $this->claims($flow));
        self::assertResponseRedirects('/login', message: 'the connection changed');
        self::assertSame(0, (int) $this->scalar('SELECT COUNT(*) FROM users WHERE tenant_id = ?'));
    }

    public function testCancelledOrUnconfiguredSignIns(): void
    {
        $flow = $this->start();
        $this->client->request('GET', '/login/entra/callback', ['state' => $flow['query']['state'], 'error' => 'access_denied']);
        self::assertResponseRedirects('/login');
        $this->client->followRedirect();
        self::assertContains('login.failed', $this->auditActions());

        $this->client->request('GET', '/login/entra', ['tenant' => 'NOSUCHTENANT']);
        self::assertResponseRedirects('/login');
        $this->client->followRedirect();
        self::assertSelectorTextContains('[role=alert]', 'not set up');

        $this->useSource('local');
        $this->client->request('GET', '/login/entra', ['tenant' => $this->tenant->prefix()->value]);
        self::assertResponseRedirects('/login');
    }

    public function testEntraAccountsCannotUseThePasswordForm(): void
    {
        $flow = $this->start();
        $this->finish($flow, $this->claims($flow));
        $this->client->restart();
        $crawler = $this->client->request('GET', '/login');
        $this->client->submit($crawler->selectButton('Sign in')->form(['_username' => $this->tenant->prefix()->value.'\\alice@contoso.test', '_password' => 'anything at all']));
        self::assertResponseRedirects('/login');
        self::assertSame(0, (int) $this->scalar('SELECT failed_logins FROM users WHERE tenant_id = ?'), 'not counted');
    }

    public function testGroupsGiveRolesAndSessionsFollowEntra(): void
    {
        $this->inTenant(function (): void {
            $em = self::getContainer()->get(EntityManagerInterface::class);
            $em->persist(new DirectoryGroupMapping($this->tenant->id(), new DirectoryGroup(self::GROUP, 'entra:'.self::GROUP, 'Keystead managers'), TenantRole::Manager, null, new \DateTimeImmutable()));
            $em->flush();
        });
        $flow = $this->start();
        $this->finish($flow, $this->claims($flow));
        self::assertSame(TenantRole::Manager, $this->user('alice@contoso.test')->role());

        // Disabled in Entra: the next session check ends the session.
        FakeEntra::user(self::ALICE, false);
        $this->connection()->update('users', ['directory_checked_at' => '2000-01-01 00:00:00'], ['tenant_id' => $this->tenant->id()->value]);
        $this->client->request('GET', '/vault/generator');
        self::assertResponseRedirects('/login');
        self::assertContains('session.ended_by_directory', $this->auditActions());
    }

    public function testAccountsWithTwoStepVerificationEnterTheirCode(): void
    {
        $flow = $this->start();
        $this->finish($flow, $this->claims($flow));
        $alice = $this->user('alice@contoso.test');
        $this->fixtures->enableTotp($alice, $this->tenant);

        $this->client->restart();
        $flow = $this->start();
        $this->finish($flow, $this->claims($flow));
        self::assertResponseRedirects('/login/code');

        // A stray redirect (for example a link someone planted) changes nothing.
        $this->client->request('GET', '/login/entra/callback', ['state' => 'forged', 'code' => 'x']);
        self::assertResponseRedirects('/login/code', message: 'back to the pending step');
        $this->client->request('GET', '/login/code');
        self::assertResponseIsSuccessful('the second step is still pending');
        self::assertSelectorExists('input[name=_code]');
    }

    public function testCommandsConfigureAndTestTheConnection(): void
    {
        $prefix = $this->tenant->prefix()->value;
        self::assertSame(Command::SUCCESS, $this->command('keystead:entra:test', ['prefix' => $prefix])->getStatusCode());
        FakeEntra::down();
        self::assertSame(Command::FAILURE, $this->command('keystead:entra:test', ['prefix' => $prefix])->getStatusCode());
        FakeEntra::down(false);

        self::assertSame(Command::INVALID, $this->command('keystead:entra:configure', ['prefix' => $prefix, '--entra-tenant' => 'common'])->getStatusCode(), 'multi-tenant endpoints are refused');

        [$certificate, $key] = self::certificate();
        $dir = sys_get_temp_dir().'/keystead-entra-'.bin2hex(random_bytes(4));
        mkdir($dir, 0o700);
        file_put_contents($dir.'/app.crt', $certificate);
        file_put_contents($dir.'/app.key', $key);
        try {
            $tester = $this->command('keystead:entra:configure', ['prefix' => $prefix, '--certificate' => $dir.'/app.crt', '--private-key' => $dir.'/app.key']);
            self::assertSame(Command::SUCCESS, $tester->getStatusCode(), $tester->getDisplay());
            self::assertStringContainsString('expires on', $tester->getDisplay());
            self::assertStringNotContainsString('PRIVATE KEY', $this->scalar('SELECT credential FROM entra_connections WHERE tenant_id = ?'), 'stored encrypted');
            // The client assertion signed with the key is accepted.
            self::assertSame(Command::SUCCESS, $this->command('keystead:entra:test', ['prefix' => $prefix])->getStatusCode());

            file_put_contents($dir.'/other.key', self::certificate()[1]);
            self::assertSame(Command::INVALID, $this->command('keystead:entra:configure', ['prefix' => $prefix, '--certificate' => $dir.'/app.crt', '--private-key' => $dir.'/other.key'])->getStatusCode(), 'key of another certificate');
        } finally {
            $files = glob($dir.'/*');
            foreach (false === $files ? [] : $files as $file) {
                unlink($file);
            }
            rmdir($dir);
        }
        self::assertContains('entra.changed', $this->auditActions());
    }

    /**
     * @return array{host: string, path: string, query: array{client_id: string, state: string, nonce: string, code_challenge: string, code_challenge_method: string, redirect_uri: string}}
     */
    private function start(): array
    {
        $this->client->request('GET', '/login/entra', ['tenant' => $this->tenant->prefix()->value]);
        $location = $this->client->getResponse()->headers->get('Location') ?? '';
        self::assertStringStartsWith('https://login.microsoftonline.com/', $location, (string) $this->client->getResponse()->getContent());
        parse_str((string) parse_url($location, \PHP_URL_QUERY), $query);
        $value = static fn (string $key): string => \is_string($query[$key] ?? null) ? $query[$key] : '';

        return [
            'host' => (string) parse_url($location, \PHP_URL_HOST),
            'path' => (string) parse_url($location, \PHP_URL_PATH),
            'query' => [
                'client_id' => $value('client_id'),
                'state' => $value('state'),
                'nonce' => $value('nonce'),
                'code_challenge' => $value('code_challenge'),
                'code_challenge_method' => $value('code_challenge_method'),
                'redirect_uri' => $value('redirect_uri'),
            ],
        ];
    }

    /**
     * @param array{query: array{state: string, nonce: string, code_challenge: string}} $flow
     * @param array<string, mixed>                                                      $claims
     * @param array<string, mixed>                                                      $header
     */
    private function finish(array $flow, array $claims, array $header = []): void
    {
        FakeEntra::nextSignIn($claims, $flow['query']['code_challenge'], $header);
        $this->client->request('GET', '/login/entra/callback', ['state' => $flow['query']['state'], 'code' => FakeEntra::CODE]);
    }

    /**
     * @param array{query: array{state: string, nonce: string, code_challenge: string}} $flow
     *
     * @return array<string, mixed>
     */
    private function claims(array $flow): array
    {
        $now = time();

        return [
            'iss' => 'https://login.microsoftonline.com/'.self::ENTRA_TENANT.'/v2.0',
            'aud' => self::CLIENT_ID,
            'tid' => self::ENTRA_TENANT,
            'oid' => self::ALICE,
            'nonce' => $flow['query']['nonce'],
            'iat' => $now,
            'nbf' => $now,
            'exp' => $now + 3600,
            'preferred_username' => 'alice@contoso.test',
            'name' => 'Alice Contoso',
        ];
    }

    /**
     * @return array{string, string} certificate and private key (PEM)
     */
    private static function certificate(): array
    {
        $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => \OPENSSL_KEYTYPE_RSA]);
        self::assertInstanceOf(\OpenSSLAsymmetricKey::class, $key);
        $csr = openssl_csr_new(['commonName' => 'keystead-test'], $key);
        self::assertInstanceOf(\OpenSSLCertificateSigningRequest::class, $csr);
        self::assertInstanceOf(\OpenSSLAsymmetricKey::class, $key);
        $x509 = openssl_csr_sign($csr, null, $key, 365);
        self::assertInstanceOf(\OpenSSLCertificate::class, $x509);
        $certificate = $pem = '';
        openssl_x509_export($x509, $certificate);
        openssl_pkey_export($key, $pem);
        self::assertIsString($certificate);
        self::assertIsString($pem);

        return [$certificate, $pem];
    }

    private function useSource(string $source): void
    {
        $this->connection()->update('tenants', ['auth_source' => $source], ['id' => $this->tenant->id()->value]);
        self::getContainer()->get(EntityManagerInterface::class)->clear();
    }

    private function user(string $username): TenantUser
    {
        $em = self::getContainer()->get(EntityManagerInterface::class);
        $em->clear();
        $user = $this->inTenant(static fn (): ?TenantUser => $em->getRepository(TenantUser::class)->findOneBy(['usernameCanonical' => $username]));
        self::assertInstanceOf(TenantUser::class, $user);

        return $user;
    }

    private function inTenant(\Closure $callback): mixed
    {
        return self::getContainer()->get(TenantContext::class)->runAs($this->tenant->id(), $callback);
    }

    /**
     * @param array<string, mixed> $input
     */
    private function command(string $name, array $input): CommandTester
    {
        $tester = new CommandTester(new Application(self::$kernel ?? self::bootKernel())->find($name));
        $tester->execute($input, ['interactive' => false]);
        self::getContainer()->get(EntityManagerInterface::class)->clear();

        return $tester;
    }

    /**
     * @return list<mixed>
     */
    private function auditActions(): array
    {
        return $this->connection()->fetchFirstColumn('SELECT action FROM audit_events WHERE tenant_id = ? ORDER BY sequence', [$this->tenant->id()->value]);
    }

    private function scalar(string $sql): string
    {
        $value = $this->connection()->fetchOne($sql, [$this->tenant->id()->value]);

        return \is_scalar($value) ? (string) $value : '';
    }

    private function connection(): Connection
    {
        return self::getContainer()->get(Connection::class);
    }

    private static function address(): string
    {
        return '10.'.random_int(0, 255).'.'.random_int(0, 255).'.'.random_int(1, 254);
    }
}
