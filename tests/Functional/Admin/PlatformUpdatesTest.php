<?php

declare(strict_types=1);

namespace Keystead\Tests\Functional\Admin;

use Doctrine\DBAL\Connection;
use Doctrine\ORM\EntityManagerInterface;
use Keystead\Admin\Http\Platform\UpdatesController;
use Keystead\Identity\Account\PlatformAdmin;
use Keystead\Identity\Security\AuthenticatedAccount;
use Keystead\Shared\Settings\PlatformSettings;
use Keystead\Tests\Support\AccountFixtures;
use Keystead\Tests\Support\InstallFixture;
use Keystead\Update\Command\UpdateCommand;
use Keystead\Update\MaintenanceWindow;
use Keystead\Update\ReleaseCheck;
use Keystead\Update\ReleaseCheckResult;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;

/**
 * Update requests in the platform administration: the page, requesting,
 * cancelling, and Docker installations.
 */
#[CoversClass(UpdatesController::class)]
#[CoversClass(MaintenanceWindow::class)]
#[CoversClass(ReleaseCheck::class)]
#[CoversClass(ReleaseCheckResult::class)]
#[Group('database')]
final class PlatformUpdatesTest extends WebTestCase
{
    private const array ENV = ['KEYSTEAD_BASE_DIR', 'KEYSTEAD_DEPLOYMENT', 'KEYSTEAD_UPDATE_WINDOW'];

    private KernelBrowser $client;
    private AccountFixtures $fixtures;
    private PlatformAdmin $admin;
    private InstallFixture $install;
    private string $secret;
    /** Time steps -1, 0 and +1 are valid; each works once and only in rising order. */
    private int $step = -1;

    protected function setUp(): void
    {
        $this->install = new InstallFixture('0.2.0');
        $docker = 'testDockerInstallationsOnlyGetTheCommands' === $this->name();
        $this->env(['KEYSTEAD_BASE_DIR' => $this->install->base, 'KEYSTEAD_DEPLOYMENT' => $docker ? 'docker' : 'vm', 'KEYSTEAD_UPDATE_WINDOW' => '02:00-04:00']);
        $this->startClient();
        self::getContainer()->get(Connection::class)->executeStatement('DELETE FROM update_requests');
        $this->fixtures = new AccountFixtures(self::getContainer());
        $this->admin = $this->fixtures->admin();
        [$this->secret] = $this->fixtures->enableTotp($this->admin);
        // The request timer ran a moment ago.
        self::getContainer()->get(PlatformSettings::class)->set(UpdateCommand::HEARTBEAT, gmdate('Y-m-d H:i:s'));
    }

    protected function tearDown(): void
    {
        self::getContainer()->get(Connection::class)->executeStatement('DELETE FROM update_requests');
        $this->fixtures->cleanUp();
        $this->install->remove();
        $this->env(array_fill_keys(self::ENV, null));
        parent::tearDown();
    }

    public function testRequestAndCancelAnUpdate(): void
    {
        $this->signIn();
        $crawler = $this->client->request('GET', '/platform/updates');
        self::assertResponseIsSuccessful();
        self::assertResponseHeaderSame('Cache-Control', 'no-store, private');
        self::assertSelectorTextContains('.details', '0.2.0');
        self::assertSelectorTextContains('main', 'Keystead 0.3.0 is available.');
        self::assertSelectorTextContains('main', 'maintenance window 02:00–04:00');
        self::assertSelectorTextContains('main', 'There is no upload in the browser.');
        // The test suite's account may change the schema: the page says so (ASVS V13.2.2).
        self::assertSelectorTextContains('.schema-account', 'may change the schema');

        // The check verifies the signed metadata; the stub has none, so it fails safely.
        $this->client->submit($crawler->selectButton('Check the release')->form());
        self::assertResponseIsSuccessful();
        self::assertSelectorTextContains('.flash-error', 'did not pass the check');

        // Without a recent heartbeat of the request timer nothing is offered.
        self::getContainer()->get(PlatformSettings::class)->set(UpdateCommand::HEARTBEAT, '2000-01-01 00:00:00');
        $crawler = $this->client->request('GET', '/platform/updates');
        self::assertSelectorTextContains('.flash-warn', 'keystead-update-requests');
        self::assertCount(0, $crawler->selectButton('Install 0.3.0 now'));
        self::getContainer()->get(PlatformSettings::class)->set(UpdateCommand::HEARTBEAT, gmdate('Y-m-d H:i:s'));

        $crawler = $this->client->request('GET', '/platform/updates');
        $this->client->submit($crawler->selectButton('Install 0.3.0 now')->form());
        self::assertResponseStatusCodeSame(422, 'installing needs a code');
        $this->assertNoRequest();

        $crawler = $this->client->request('GET', '/platform/updates');
        $this->client->submit($crawler->selectButton('Install 0.3.0 now')->form(['version' => '0.4.0', 'code' => $this->code()]));
        self::assertResponseStatusCodeSame(422);
        self::assertSelectorTextContains('.flash-error', 'no longer available');
        $this->assertNoRequest();

        $crawler = $this->client->request('GET', '/platform/updates');
        $this->client->submit($crawler->selectButton('Install 0.3.0 now')->form(['code' => $this->code()]));
        self::assertResponseRedirects('/platform/updates', 303);
        $crawler = $this->client->followRedirect();
        self::assertSelectorTextContains('.flash-success', 'starts it within a minute');
        self::assertSelectorTextContains('main', 'Version 0.3.0 is requested by '.$this->admin->username());
        self::assertCount(0, $crawler->selectButton('Install 0.3.0 now'), 'one request at a time');
        $row = $this->connection()->fetchAssociative('SELECT version, installed_version, status, requested_by FROM update_requests');
        self::assertSame(['version' => '0.3.0', 'installed_version' => '0.2.0', 'status' => 'pending', 'requested_by' => $this->admin->id()], $row);
        self::assertSame('platform_admin', $this->connection()->fetchOne("SELECT actor_type FROM platform_audit_events WHERE action = 'update.requested' ORDER BY sequence DESC"));

        // A forged second request is refused as well.
        $this->client->request('POST', '/platform/updates', ['action' => 'install_now', 'version' => '0.3.0', 'code' => $this->code(), '_csrf_token' => $crawler->filter('input[name="_csrf_token"]')->last()->attr('value')]);
        self::assertResponseStatusCodeSame(422);
        self::assertSelectorTextContains('.flash-error', 'Another update request');

        $crawler = $this->client->request('GET', '/platform/updates');
        $this->client->submit($crawler->selectButton('Cancel the request')->form());
        self::assertResponseRedirects('/platform/updates', 303);
        $this->client->followRedirect();
        self::assertSelectorTextContains('.flash-success', 'cancelled');
        self::assertSame('cancelled', $this->connection()->fetchOne('SELECT status FROM update_requests'));
        self::assertSame('platform_admin', $this->connection()->fetchOne("SELECT actor_type FROM platform_audit_events WHERE action = 'update.cancelled' ORDER BY sequence DESC"));
    }

    public function testScheduleForTheMaintenanceWindow(): void
    {
        $this->signIn();
        $crawler = $this->client->request('GET', '/platform/updates');
        $this->client->submit($crawler->selectButton('Install in the maintenance window (02:00–04:00)')->form(['code' => $this->code()]));
        self::assertResponseRedirects('/platform/updates', 303);
        $notBefore = $this->connection()->fetchOne('SELECT not_before FROM update_requests');
        self::assertIsString($notBefore);
        $expires = $this->connection()->fetchOne('SELECT expires_at FROM update_requests');
        self::assertIsString($expires);
        $utc = new \DateTimeZone('UTC');
        self::assertLessThanOrEqual(7200, new \DateTimeImmutable($expires, $utc)->getTimestamp() - new \DateTimeImmutable($notBefore, $utc)->getTimestamp(), 'expires with the window');
        $local = new \DateTimeImmutable($notBefore, new \DateTimeZone('UTC'))->setTimezone(new \DateTimeZone(date_default_timezone_get()));
        self::assertTrue(MaintenanceWindow::parse('02:00-04:00')?->contains($local) ?? false, 'starts inside the window');
        self::assertLessThanOrEqual(86_400, $local->getTimestamp() - time());
    }

    public function testDockerInstallationsOnlyGetTheCommands(): void
    {
        $this->signIn();
        $this->client->request('GET', '/platform/updates');
        self::assertResponseIsSuccessful();
        self::assertSelectorTextContains('main', 'docker compose pull');
        self::assertSelectorNotExists('button[value="install_now"]');

        $this->client->request('GET', '/platform/updates', server: ['HTTP_ACCEPT_LANGUAGE' => 'de']);
        self::assertSelectorTextContains('main', 'Der Container aktualisiert sich nie selbst');
    }

    private function startClient(): void
    {
        $this->client = self::createClient([], ['HTTP_ACCEPT_LANGUAGE' => 'en']);
        $this->client->disableReboot();
        self::getContainer()->set('http_client', new MockHttpClient(static fn (string $method, string $url): MockResponse => str_contains($url, '/releases/latest')
            ? new MockResponse(self::releaseJson('v0.3.0'))
            : new MockResponse('', ['http_code' => 404])));
    }

    private function assertNoRequest(): void
    {
        self::assertEquals(0, $this->connection()->fetchOne('SELECT COUNT(*) FROM update_requests'));
    }

    private function connection(): Connection
    {
        return self::getContainer()->get(Connection::class);
    }

    private function signIn(): void
    {
        $admin = self::getContainer()->get(EntityManagerInterface::class)->find(PlatformAdmin::class, $this->admin->id());
        self::assertInstanceOf(PlatformAdmin::class, $admin);
        $this->client->loginUser(AuthenticatedAccount::forPlatformAdmin($admin), 'platform');
    }

    private function code(): string
    {
        return AccountFixtures::code($this->secret, $this->step++);
    }

    /**
     * @param array<string, string|null> $values
     */
    private function env(array $values): void
    {
        foreach ($values as $name => $value) {
            if (null === $value) {
                unset($_ENV[$name], $_SERVER[$name]);
                putenv($name);
            } else {
                $_ENV[$name] = $_SERVER[$name] = $value;
                putenv($name.'='.$value);
            }
        }
    }

    private static function releaseJson(string $tag): string
    {
        $assets = [];
        foreach (['SHA256SUMS', 'SHA256SUMS.minisig', 'release-manifest.json', 'keystead-'.ltrim($tag, 'v').'.tar.gz'] as $i => $name) {
            $assets[] = [
                'id' => $i + 1,
                'name' => $name,
                'url' => 'https://api.github.com/repos/k3rmit-ai/keystead/releases/assets/'.($i + 1),
                'browser_download_url' => 'https://github.com/k3rmit-ai/keystead/releases/download/'.$tag.'/'.$name,
            ];
        }

        return json_encode(['tag_name' => $tag, 'draft' => false, 'prerelease' => false, 'body' => "## Features\n* Web updates", 'published_at' => '2026-12-19T10:00:00Z', 'assets' => $assets], \JSON_THROW_ON_ERROR);
    }
}
