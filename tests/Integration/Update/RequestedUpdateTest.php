<?php

declare(strict_types=1);

namespace Keystead\Tests\Integration\Update;

use Doctrine\DBAL\Connection;
use Keystead\Audit\AuditTrail;
use Keystead\Shared\Settings\PlatformSettings;
use Keystead\Tests\Support\InstallFixture;
use Keystead\Tests\Support\MinisignTestSigner;
use Keystead\Tests\Support\ReleaseFixture;
use Keystead\Update\Command\UpdateCommand;
use Keystead\Update\Request\RequestProgressLogger;
use Keystead\Update\Request\UpdateRequest;
use Keystead\Update\Request\UpdateRequestRefused;
use Keystead\Update\Request\UpdateRequests;
use Keystead\Update\Request\UpdateRequestStatus;
use Keystead\Update\Source\UpdateChannel;
use Keystead\Update\UpdaterFactory;
use Keystead\Update\Version;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use Psr\Log\NullLogger;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;
use Symfony\Component\Clock\MockClock;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;
use Symfony\Component\Lock\LockFactory;

/**
 * Update requests: storing them, the one-active rule, and carrying them
 * out with `keystead:update --requested`.
 */
#[CoversClass(UpdateRequests::class)]
#[CoversClass(UpdateRequest::class)]
#[CoversClass(UpdateRequestStatus::class)]
#[CoversClass(UpdateRequestRefused::class)]
#[CoversClass(RequestProgressLogger::class)]
#[CoversClass(UpdateCommand::class)]
#[Group('database')]
final class RequestedUpdateTest extends KernelTestCase
{
    private Connection $connection;
    private MockClock $clock;
    private UpdateRequests $requests;
    private InstallFixture $install;

    protected function setUp(): void
    {
        self::bootKernel();
        $this->connection = self::getContainer()->get(Connection::class);
        $this->connection->executeStatement('DELETE FROM update_requests');
        $this->clock = new MockClock('2026-12-21 10:00:00', 'UTC');
        $this->requests = new UpdateRequests($this->connection, self::getContainer()->get(LockFactory::class), $this->clock);
        $this->install = new InstallFixture('0.2.0');
    }

    protected function tearDown(): void
    {
        $this->connection->executeStatement('DELETE FROM update_requests');
        $this->install->remove();
        parent::tearDown();
    }

    public function testOneActiveRequestAndCancelling(): void
    {
        $first = $this->request('0.3.0');
        self::assertSame(UpdateRequestStatus::Pending, $first->status);
        self::assertSame('0.2.0', $first->installedVersion);
        self::assertSame('admin', $first->requestedByLabel);

        try {
            $this->request('0.3.0');
            self::fail('only one request may be active');
        } catch (UpdateRequestRefused $e) {
            self::assertSame(UpdateRequestRefused::ACTIVE, $e->reason);
        }

        self::assertTrue($this->requests->cancel($first->id));
        self::assertFalse($this->requests->cancel($first->id), 'only pending requests can be cancelled');
        self::assertNull($this->requests->active());
        self::assertSame(UpdateRequestStatus::Cancelled, $this->requests->find($first->id)?->status);

        $this->expectExceptionObject(new UpdateRequestRefused(UpdateRequestRefused::NOT_NEWER));
        $this->request('0.2.0');
    }

    public function testClaimingRespectsTheStartTimeAndHappensOnce(): void
    {
        $request = $this->request('0.3.0', new \DateTimeImmutable('2026-12-22 02:00:00', new \DateTimeZone('UTC')));
        self::assertNull($this->requests->claimDue(), 'not before the maintenance window');

        $this->clock->modify('+16 hours 30 minutes');
        $claimed = $this->requests->claimDue();
        self::assertNotNull($claimed, 'due request claimed');
        self::assertSame($request->id, $claimed->id);
        self::assertSame(UpdateRequestStatus::Running, $claimed->status);
        self::assertNull($this->requests->claimDue(), 'a request is claimed once');
        self::assertFalse($this->requests->cancel($request->id), 'running requests cannot be cancelled');

        new RequestProgressLogger(new NullLogger(), $this->requests, $request->id)->info('Downloading package {name}.', ['name' => 'keystead-0.3.0.tar.gz']);
        self::assertSame('Downloading package keystead-0.3.0.tar.gz.', $this->requests->find($request->id)?->step);

        $this->requests->finish($request->id, UpdateRequestStatus::Succeeded, 'Updated.');
        $done = $this->requests->find($request->id) ?? self::fail('request missing');
        self::assertSame(UpdateRequestStatus::Succeeded, $done->status);
        self::assertNotNull($done->finishedAt);
        self::assertSame([$request->id], array_map(static fn (UpdateRequest $r): string => $r->id, $this->requests->recent()));
    }

    public function testRequestsExpireAndDeadRunsAreFailed(): void
    {
        $late = $this->request('0.3.0');
        $this->clock->modify('+3 hours');
        self::assertNull($this->requests->claimDue(), 'too late: the confirmation was for another time');
        $expired = $this->requests->find($late->id) ?? self::fail('request missing');
        self::assertSame(UpdateRequestStatus::Failed, $expired->status);
        self::assertStringContainsString('expired', (string) $expired->message);

        $dead = $this->request('0.3.0');
        $this->requests->claimDue();
        self::assertSame(1, $this->requests->failInterrupted());
        self::assertSame(UpdateRequestStatus::Failed, $this->requests->find($dead->id)?->status);

        $requeued = $this->request('0.3.0');
        $this->requests->claimDue();
        $this->requests->requeue($requeued->id);
        self::assertSame(UpdateRequestStatus::Pending, $this->requests->find($requeued->id)?->status);
    }

    public function testTheChannelComesFromTheServerConfiguration(): void
    {
        $request = $this->request('0.3.0', channel: UpdateChannel::Alpha);
        $tester = $this->tester(new MockHttpClient(new MockResponse(self::releaseJson('v0.3.0'))));

        self::assertSame(Command::FAILURE, $tester->execute(['--requested' => true]));
        self::assertStringContainsString('this server follows stable', (string) $this->requests->find($request->id)?->message);
        self::assertSame($this->install->base.'/releases/0.2.0', $this->install->currentTarget());
    }

    public function testEveryRunLeavesAHeartbeat(): void
    {
        $settings = self::getContainer()->get(PlatformSettings::class);
        $settings->set(UpdateCommand::HEARTBEAT, '2000-01-01 00:00:00');
        $this->tester(new MockHttpClient())->execute(['--requested' => true]);

        self::assertNotSame('2000-01-01 00:00:00', $settings->get(UpdateCommand::HEARTBEAT));
    }

    public function testNothingDueDoesNothing(): void
    {
        $tester = $this->tester(new MockHttpClient());

        self::assertSame(Command::SUCCESS, $tester->execute(['--requested' => true]));
        self::assertSame('', trim($tester->getDisplay()));
    }

    public function testDockerNeverTakesRequests(): void
    {
        $this->request('0.3.0');
        $tester = $this->tester(new MockHttpClient(), 'docker');

        self::assertSame(Command::SUCCESS, $tester->execute(['--requested' => true]));
        self::assertSame(UpdateRequestStatus::Pending, $this->requests->active()?->status);
    }

    public function testARequestThatIsNoLongerTheNewestFails(): void
    {
        $request = $this->request('0.3.0');
        $tester = $this->tester(new MockHttpClient(new MockResponse(self::releaseJson('v0.3.1'))));

        self::assertSame(Command::FAILURE, $tester->execute(['--requested' => true]));
        $failed = $this->requests->find($request->id) ?? self::fail('request missing');
        self::assertSame(UpdateRequestStatus::Failed, $failed->status);
        self::assertStringContainsString('no longer the newest', (string) $failed->message);
        self::assertSame($this->install->base.'/releases/0.2.0', $this->install->currentTarget());
        self::assertSame(['update.started', 'update.failed'], $this->platformActions($request->id));
    }

    public function testReleasesAreVerifiedAsOnTheCommandLine(): void
    {
        $request = $this->request('0.3.0');
        $dir = $this->install->base.'/remote';
        ReleaseFixture::build($dir, '0.3.0', new MinisignTestSigner());
        $files = [];
        foreach (['SHA256SUMS', 'SHA256SUMS.minisig', 'release-manifest.json', 'keystead-0.3.0.tar.gz'] as $name) {
            $files[] = new MockResponse((string) file_get_contents($dir.'/'.$name));
        }
        $tester = $this->tester(new MockHttpClient([new MockResponse(self::releaseJson('v0.3.0')), ...$files]));

        self::assertSame(Command::FAILURE, $tester->execute(['--requested' => true]));
        $failed = $this->requests->find($request->id) ?? self::fail('request missing');
        self::assertSame(UpdateRequestStatus::Failed, $failed->status);
        self::assertStringContainsString('untrusted key', (string) $failed->message);
        self::assertSame($this->install->base.'/releases/0.2.0', $this->install->currentTarget(), 'nothing installed');
    }

    private function request(string $version, ?\DateTimeImmutable $notBefore = null, UpdateChannel $channel = UpdateChannel::Stable): UpdateRequest
    {
        $notBefore ??= $this->clock->now();

        return $this->requests->request(Version::fromString($version), $channel, Version::fromString('0.2.0'), $notBefore, $notBefore->modify('+2 hours'), '00000000-0000-7000-8000-000000000001', 'admin');
    }

    private function tester(MockHttpClient $http, string $deployment = 'vm'): CommandTester
    {
        $factory = new UpdaterFactory($this->install->base.'/current', '', 'k3rmit-ai/keystead', '', '', $http, $this->connection, '');

        return new CommandTester(new UpdateCommand($factory, new NullLogger(), 'stable', 'notify', '', $deployment, $this->requests, self::getContainer()->get(AuditTrail::class), self::getContainer()->get(PlatformSettings::class)));
    }

    /**
     * @return list<string> update actions of the platform chain for the request
     */
    private function platformActions(string $requestId): array
    {
        return array_values(array_filter($this->connection->fetchFirstColumn(
            "SELECT action FROM platform_audit_events WHERE action LIKE 'update.%' AND subject_id = ? ORDER BY sequence",
            [$requestId],
        ), \is_string(...)));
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

        return json_encode(['tag_name' => $tag, 'draft' => false, 'prerelease' => false, 'body' => 'Notes', 'published_at' => '2026-12-19T10:00:00Z', 'assets' => $assets], \JSON_THROW_ON_ERROR);
    }
}
