<?php

declare(strict_types=1);

namespace Keystead\Tests\Unit\Update\Source;

use Keystead\Update\Source\AvailableRelease;
use Keystead\Update\Source\GitHubReleaseSource;
use Keystead\Update\Source\UpdateChannel;
use Keystead\Update\UpdateFailed;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Filesystem\Filesystem;
use Symfony\Component\HttpClient\MockHttpClient;
use Symfony\Component\HttpClient\Response\MockResponse;

#[CoversClass(GitHubReleaseSource::class)]
#[CoversClass(AvailableRelease::class)]
#[CoversClass(UpdateChannel::class)]
final class GitHubReleaseSourceTest extends TestCase
{
    private const string REPO = 'k3rmit-ai/keystead';

    private string $cache;
    private string $dir;

    protected function setUp(): void
    {
        $this->dir = sys_get_temp_dir().'/keystead-gh-'.bin2hex(random_bytes(6));
        mkdir($this->dir);
        $this->cache = $this->dir.'/cache.json';
    }

    protected function tearDown(): void
    {
        new Filesystem()->remove($this->dir);
    }

    public function testStableChannelUsesLatestEndpointAndParsesRelease(): void
    {
        /** @var list<array{string, array<array-key, mixed>}> $requests */
        $requests = [];
        $client = new MockHttpClient(static function (string $method, string $url, array $options) use (&$requests): MockResponse {
            $requests[] = [$url, $options];

            return new MockResponse(self::json(self::release('v0.3.0', false)), ['response_headers' => ['etag' => '"abc"']]);
        });

        $release = $this->source($client)->latest(UpdateChannel::Stable);

        self::assertNotNull($release);
        self::assertSame('0.3.0', $release->version->toString());
        self::assertSame('Changelog text', $release->notes);
        self::assertSame('2026-12-19', $release->publishedAt?->format('Y-m-d'));
        self::assertCount(1, $requests);
        [$url, $options] = $requests[0];
        self::assertSame('https://api.github.com/repos/'.self::REPO.'/releases/latest', $url);
        self::assertSame(['Accept: application/vnd.github+json'], self::header($options, 'accept'));
        self::assertNull(self::header($options, 'authorization'));
        self::assertStringStartsWith('https://github.com/'.self::REPO.'/releases/download/v0.3.0/', $release->assetUrl('SHA256SUMS'));
    }

    public function testReusesCachedBodyOnNotModified(): void
    {
        $calls = 0;
        $client = new MockHttpClient(static function (string $method, string $url, array $options) use (&$calls): MockResponse {
            ++$calls;
            if (1 === $calls) {
                return new MockResponse(self::json(self::release('v0.3.0', false)), ['response_headers' => ['etag' => '"abc"']]);
            }
            self::assertSame(['If-None-Match: "abc"'], self::header($options, 'if-none-match'));

            return new MockResponse('', ['http_code' => 304]);
        });
        $source = $this->source($client);

        $source->latest(UpdateChannel::Stable);
        $again = $source->latest(UpdateChannel::Stable);

        self::assertSame(2, $calls);
        self::assertSame('0.3.0', $again?->version->toString());
    }

    public function testBetaChannelPicksHighestNonAlphaReleaseAndSkipsDrafts(): void
    {
        $client = new MockHttpClient(new MockResponse(self::json([
            self::release('v0.5.0-alpha.1', true),
            self::release('v0.4.0-rc.1', true),
            self::release('v0.4.0-beta.2', true),
            self::release('v0.3.0', false),
            ['draft' => true] + self::release('v0.6.0', false),
            self::release('not-a-version', false),
            'garbage',
        ])));

        self::assertSame('0.4.0-rc.1', $this->source($client)->latest(UpdateChannel::Beta)?->version->toString());
    }

    public function testAlphaChannelAcceptsEverything(): void
    {
        $client = new MockHttpClient(new MockResponse(self::json([self::release('v0.3.0', false), self::release('v0.4.0-alpha.1', true)])));

        self::assertSame('0.4.0-alpha.1', $this->source($client)->latest(UpdateChannel::Alpha)?->version->toString());
    }

    public function testStableIgnoresReleaseMarkedPrerelease(): void
    {
        $client = new MockHttpClient(new MockResponse(self::json(self::release('v0.3.0', true))));

        self::assertNull($this->source($client)->latest(UpdateChannel::Stable));
    }

    public function testNoReleaseYieldsNull(): void
    {
        $client = new MockHttpClient(new MockResponse('{"message":"Not Found"}', ['http_code' => 404]));

        self::assertNull($this->source($client)->latest(UpdateChannel::Stable));
    }

    public function testRateLimitIsReported(): void
    {
        $client = new MockHttpClient(new MockResponse('{}', ['http_code' => 403, 'response_headers' => ['x-ratelimit-remaining' => '0', 'x-ratelimit-reset' => '1766150000']]));

        $this->expectException(UpdateFailed::class);
        $this->expectExceptionMessageMatches('/rate limit/i');
        $this->source($client)->latest(UpdateChannel::Stable);
    }

    public function testServerErrorIsReported(): void
    {
        $client = new MockHttpClient(new MockResponse('oops', ['http_code' => 500]));

        $this->expectException(UpdateFailed::class);
        $this->source($client)->latest(UpdateChannel::Stable);
    }

    public function testInvalidJsonIsReported(): void
    {
        $client = new MockHttpClient(new MockResponse('{not json'));

        $this->expectException(UpdateFailed::class);
        $this->source($client)->latest(UpdateChannel::Stable);
    }

    public function testAssetsPointingElsewhereAreIgnored(): void
    {
        $release = self::release('v0.3.0', false);
        $release['assets'] = [[
            'id' => 1,
            'name' => 'SHA256SUMS',
            'url' => 'https://api.github.com/repos/'.self::REPO.'/releases/assets/1',
            'browser_download_url' => 'https://evil.example/SHA256SUMS',
        ]];
        $client = new MockHttpClient(new MockResponse(self::json($release)));

        $parsed = $this->source($client)->latest(UpdateChannel::Stable);
        self::assertNotNull($parsed);

        $this->expectException(UpdateFailed::class);
        $parsed->assetUrl('SHA256SUMS');
    }

    public function testDownloadsAssetWithinSizeLimit(): void
    {
        $client = new MockHttpClient([new MockResponse(self::json(self::release('v0.3.0', false))), new MockResponse('checksums')]);
        $source = $this->source($client);
        $release = $source->latest(UpdateChannel::Stable);
        self::assertNotNull($release);

        $source->download($release, 'SHA256SUMS', $this->dir.'/SHA256SUMS', 100);

        self::assertSame('checksums', file_get_contents($this->dir.'/SHA256SUMS'));
    }

    public function testDownloadAbortsWhenTooLarge(): void
    {
        $client = new MockHttpClient([new MockResponse(self::json(self::release('v0.3.0', false))), new MockResponse(str_repeat('x', 500))]);
        $source = $this->source($client);
        $release = $source->latest(UpdateChannel::Stable);
        self::assertNotNull($release);

        try {
            $source->download($release, 'SHA256SUMS', $this->dir.'/SHA256SUMS', 100);
            self::fail('Expected UpdateFailed');
        } catch (UpdateFailed $e) {
            self::assertStringContainsString('larger than expected', $e->getMessage());
        }
        self::assertFileDoesNotExist($this->dir.'/SHA256SUMS');
    }

    public function testDownloadFailsOnHttpError(): void
    {
        $client = new MockHttpClient([new MockResponse(self::json(self::release('v0.3.0', false))), new MockResponse('', ['http_code' => 404])]);
        $source = $this->source($client);
        $release = $source->latest(UpdateChannel::Stable);
        self::assertNotNull($release);

        try {
            $source->download($release, 'SHA256SUMS', $this->dir.'/SHA256SUMS', 100);
            self::fail('Expected UpdateFailed');
        } catch (UpdateFailed $e) {
            self::assertStringContainsString('HTTP 404', $e->getMessage());
        }
        self::assertFileDoesNotExist($this->dir.'/SHA256SUMS');
    }

    public function testDownloadFailsForUnknownAsset(): void
    {
        $client = new MockHttpClient([new MockResponse(self::json(self::release('v0.3.0', false)))]);
        $source = $this->source($client);
        $release = $source->latest(UpdateChannel::Stable);
        self::assertNotNull($release);

        $this->expectException(UpdateFailed::class);
        $source->download($release, 'unknown.bin', $this->dir.'/unknown.bin', 100);
    }

    public function testTokenIsSentToTheApiAndUsedForAssetDownloads(): void
    {
        /** @var list<array{string, array<array-key, mixed>}> $seen */
        $seen = [];
        $client = new MockHttpClient(static function (string $method, string $url, array $options) use (&$seen): MockResponse {
            $seen[] = [$url, $options];

            return 1 === \count($seen) ? new MockResponse(self::json(self::release('v0.3.0', false))) : new MockResponse('data');
        });
        $source = new GitHubReleaseSource($client, self::REPO, 'secret-token', $this->cache);
        $release = $source->latest(UpdateChannel::Stable);
        self::assertNotNull($release);

        $source->download($release, 'SHA256SUMS', $this->dir.'/SHA256SUMS', 100);

        self::assertCount(2, $seen);
        self::assertSame(['Authorization: Bearer secret-token'], self::header($seen[0][1], 'authorization'));
        self::assertSame('https://api.github.com/repos/'.self::REPO.'/releases/assets/1', $seen[1][0]);
        self::assertSame(['Authorization: Bearer secret-token'], self::header($seen[1][1], 'authorization'));
        self::assertSame(['Accept: application/octet-stream'], self::header($seen[1][1], 'accept'));
    }

    public function testRejectsInvalidRepositoryName(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new GitHubReleaseSource(new MockHttpClient(), 'evil/../repo', null, $this->cache);
    }

    public function testChannelRules(): void
    {
        $stable = \Keystead\Update\Version::fromString('1.0.0');
        $rc = \Keystead\Update\Version::fromString('1.0.0-rc.1');
        $alpha = \Keystead\Update\Version::fromString('1.0.0-alpha.1');

        self::assertSame([true, false, false], [UpdateChannel::Stable->accepts($stable), UpdateChannel::Stable->accepts($rc), UpdateChannel::Stable->accepts($alpha)]);
        self::assertSame([true, true, false], [UpdateChannel::Beta->accepts($stable), UpdateChannel::Beta->accepts($rc), UpdateChannel::Beta->accepts($alpha)]);
        self::assertSame([true, true, true], [UpdateChannel::Alpha->accepts($stable), UpdateChannel::Alpha->accepts($rc), UpdateChannel::Alpha->accepts($alpha)]);
    }

    private function source(MockHttpClient $client): GitHubReleaseSource
    {
        return new GitHubReleaseSource($client, self::REPO, null, $this->cache);
    }

    private static function json(mixed $data): string
    {
        return json_encode($data, \JSON_THROW_ON_ERROR);
    }

    /**
     * @param array<array-key, mixed> $options
     */
    private static function header(array $options, string $name): mixed
    {
        $headers = $options['normalized_headers'] ?? null;

        return \is_array($headers) ? ($headers[$name] ?? null) : null;
    }

    /**
     * @return array<string, mixed>
     */
    private static function release(string $tag, bool $prerelease): array
    {
        $assets = [];
        foreach (['SHA256SUMS', 'SHA256SUMS.minisig', 'release-manifest.json', 'keystead-'.ltrim($tag, 'v').'.tar.gz'] as $i => $name) {
            $assets[] = [
                'id' => $i + 1,
                'name' => $name,
                'url' => 'https://api.github.com/repos/'.self::REPO.'/releases/assets/'.($i + 1),
                'browser_download_url' => 'https://github.com/'.self::REPO.'/releases/download/'.$tag.'/'.$name,
            ];
        }

        return [
            'tag_name' => $tag,
            'draft' => false,
            'prerelease' => $prerelease,
            'body' => 'Changelog text',
            'published_at' => '2026-12-19T10:00:00Z',
            'assets' => $assets,
        ];
    }
}
