<?php

declare(strict_types=1);

namespace Keystead\Tests\Functional\Metrics;

use Doctrine\DBAL\Connection;
use Keystead\Audit\Actor;
use Keystead\Audit\AuditTrail;
use Keystead\Metrics\MetricsCollector;
use Keystead\Metrics\MetricsController;
use Keystead\Metrics\PrometheusText;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tenancy\TenantDataEraser;
use Keystead\Tests\Support\AccountFixtures;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Contracts\Cache\CacheInterface;

/**
 * Prometheus metrics: off by default, bearer token and address list, totals
 * only (ADR 0043).
 */
#[CoversClass(MetricsController::class)]
#[CoversClass(MetricsCollector::class)]
#[CoversClass(PrometheusText::class)]
#[Group('database')]
final class MetricsTest extends WebTestCase
{
    private const string TOKEN = 'metrics-token-0123456789abcdef0123456789';

    private ?AccountFixtures $fixtures = null;
    private ?Tenant $tenant = null;

    protected function tearDown(): void
    {
        foreach (['KEYSTEAD_METRICS_TOKEN', 'KEYSTEAD_METRICS_ALLOW'] as $name) {
            unset($_SERVER[$name], $_ENV[$name]);
        }
        $tenant = $this->tenant;
        if (null !== $tenant) {
            $container = self::getContainer();
            $container->get(Connection::class)->transactional(static fn () => $container->get(TenantDataEraser::class)->erase($tenant->id()));
            $this->fixtures?->cleanUp();
        }
        parent::tearDown();
    }

    public function testOffWithoutAToken(): void
    {
        $client = self::createClient();
        $client->request('GET', '/metrics', server: ['HTTP_AUTHORIZATION' => 'Bearer anything']);

        self::assertResponseStatusCodeSame(404);
    }

    public function testATokenIsRequiredAndTotalsAreReported(): void
    {
        $client = $this->client();
        $this->fixtures = new AccountFixtures(self::getContainer());
        $this->tenant = $this->fixtures->tenant('METRICX');
        $tenant = $this->tenant;
        $trail = self::getContainer()->get(AuditTrail::class);
        self::getContainer()->get(TenantContext::class)->runAs($tenant->id(), static fn () => $trail->recordTenantEvent('login.failed', Actor::system('test'), []));
        self::getContainer()->get(CacheInterface::class)->delete('keystead_metrics');

        $client->request('GET', '/metrics');
        self::assertResponseStatusCodeSame(401);
        self::assertResponseHeaderSame('WWW-Authenticate', 'Bearer realm="keystead-metrics"');
        $client->request('GET', '/metrics', server: ['HTTP_AUTHORIZATION' => 'Bearer wrong-'.self::TOKEN]);
        self::assertResponseStatusCodeSame(401);

        $client->request('GET', '/metrics', server: ['HTTP_AUTHORIZATION' => 'Bearer '.self::TOKEN]);
        self::assertResponseIsSuccessful();
        self::assertResponseHeaderSame('Content-Type', PrometheusText::CONTENT_TYPE);
        self::assertResponseNotHasHeader('Set-Cookie');
        $body = (string) $client->getResponse()->getContent();
        self::assertStringContainsString("# TYPE keystead_tenants gauge\n", $body);
        self::assertMatchesRegularExpression('/^keystead_tenants\{status="active"\} [1-9]\d*$/m', $body);
        self::assertMatchesRegularExpression('/^keystead_sign_ins_last_hour\{result="failure"\} [1-9]\d*$/m', $body);
        self::assertMatchesRegularExpression('/^keystead_queue_oldest_message_age_seconds \d+$/m', $body);
        self::assertMatchesRegularExpression('/^keystead_backup_tenants_without_backup [1-9]\d*$/m', $body);
        self::assertStringContainsString('keystead_info{version="', $body);
        self::assertStringNotContainsString($tenant->prefix()->value, $body, 'Metrics never name tenants.');
    }

    public function testTheAddressListIsEnforced(): void
    {
        $_SERVER['KEYSTEAD_METRICS_ALLOW'] = $_ENV['KEYSTEAD_METRICS_ALLOW'] = '10.0.0.0/8, 192.0.2.5';
        $client = $this->client();

        $client->request('GET', '/metrics', server: ['REMOTE_ADDR' => '198.51.100.7', 'HTTP_AUTHORIZATION' => 'Bearer '.self::TOKEN]);
        self::assertResponseStatusCodeSame(403);
        $client->request('GET', '/metrics', server: ['REMOTE_ADDR' => '10.20.30.40', 'HTTP_AUTHORIZATION' => 'Bearer '.self::TOKEN]);
        self::assertResponseIsSuccessful();
        $client->request('GET', '/metrics', server: ['REMOTE_ADDR' => '192.0.2.5', 'HTTP_AUTHORIZATION' => 'Bearer '.self::TOKEN]);
        self::assertResponseIsSuccessful();
    }

    public function testAShortTokenKeepsTheEndpointOff(): void
    {
        $_SERVER['KEYSTEAD_METRICS_TOKEN'] = $_ENV['KEYSTEAD_METRICS_TOKEN'] = 'too-short';
        $client = self::createClient();
        $client->request('GET', '/metrics', server: ['HTTP_AUTHORIZATION' => 'Bearer too-short']);

        self::assertResponseStatusCodeSame(404);
    }

    private function client(): KernelBrowser
    {
        $_SERVER['KEYSTEAD_METRICS_TOKEN'] = $_ENV['KEYSTEAD_METRICS_TOKEN'] = self::TOKEN;

        return self::createClient();
    }
}
