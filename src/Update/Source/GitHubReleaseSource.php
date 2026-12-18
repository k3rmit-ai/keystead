<?php

declare(strict_types=1);

namespace Keystead\Update\Source;

use Keystead\Update\UpdateFailed;
use Keystead\Update\Version;
use Symfony\Contracts\HttpClient\Exception\ExceptionInterface;
use Symfony\Contracts\HttpClient\HttpClientInterface;
use Symfony\Contracts\HttpClient\ResponseInterface;

/**
 * Reads releases from the GitHub Releases API.
 *
 * Drafts are ignored, pre-releases only on the beta/alpha channels. API
 * responses are cached with their ETag. Assets are only accepted when they
 * belong to the configured repository. With a token (private forks), assets
 * are downloaded through the API; Symfony HttpClient drops the
 * Authorization header on the redirect to the storage host.
 */
final class GitHubReleaseSource implements ReleaseSource
{
    private const string REPOSITORY_PATTERN = '/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})\/[A-Za-z0-9._-]{1,100}$/D';

    private string $apiBase;

    public function __construct(
        private readonly HttpClientInterface $client,
        private readonly string $repository,
        #[\SensitiveParameter]
        private readonly ?string $token,
        private readonly string $cacheFile,
        string $apiBase = 'https://api.github.com',
    ) {
        if (1 !== preg_match(self::REPOSITORY_PATTERN, $repository) || str_contains($repository, '..')) {
            throw new \InvalidArgumentException('Invalid repository name; expected "owner/name".');
        }
        $this->apiBase = rtrim($apiBase, '/');
    }

    public function latest(UpdateChannel $channel): ?AvailableRelease
    {
        if (UpdateChannel::Stable === $channel) {
            $data = $this->getJson('/repos/'.$this->repository.'/releases/latest');
            $release = null === $data ? null : $this->parse($data);

            return null !== $release && $channel->accepts($release->version) ? $release : null;
        }

        $data = $this->getJson('/repos/'.$this->repository.'/releases?per_page=30');
        $best = null;
        foreach (null === $data ? [] : $data as $item) {
            $release = \is_array($item) ? $this->parse($item) : null;
            if (null !== $release && $channel->accepts($release->version) && (null === $best || $release->version->isNewerThan($best->version))) {
                $best = $release;
            }
        }

        return $best;
    }

    public function download(AvailableRelease $release, string $assetName, string $targetPath, int $maxBytes): void
    {
        $useApi = null !== $this->token && '' !== $this->token;
        $url = $useApi ? $release->assetApiUrl($assetName) : $release->assetUrl($assetName);
        $headers = ['Accept' => 'application/octet-stream', 'User-Agent' => 'keystead-updater'];
        if ($useApi) {
            $headers['Authorization'] = 'Bearer '.$this->token;
        }

        $handle = @fopen($targetPath, 'x');
        if (false === $handle) {
            throw UpdateFailed::at('download', \sprintf('Cannot create %s.', basename($targetPath)));
        }

        $bytes = 0;
        try {
            $response = $this->client->request('GET', $url, ['headers' => $headers, 'max_redirects' => 5, 'timeout' => 30, 'max_duration' => 900]);
            if (200 !== $response->getStatusCode()) {
                throw UpdateFailed::at('download', \sprintf('Download of %s failed with HTTP %d.', $assetName, $response->getStatusCode()));
            }
            foreach ($this->client->stream($response) as $chunk) {
                $content = $chunk->getContent();
                $bytes += \strlen($content);
                if ($bytes > $maxBytes) {
                    $response->cancel();
                    throw UpdateFailed::at('download', \sprintf('%s is larger than expected.', $assetName));
                }
                fwrite($handle, $content);
            }
        } catch (ExceptionInterface $e) {
            fclose($handle);
            unlink($targetPath);
            throw UpdateFailed::at('download', \sprintf('Download of %s failed: %s', $assetName, $e->getMessage()), $e);
        } catch (UpdateFailed $e) {
            fclose($handle);
            unlink($targetPath);
            throw $e;
        }
        fclose($handle);
    }

    /**
     * @return array<array-key, mixed>|null null when the repository has no matching release
     */
    private function getJson(string $path): ?array
    {
        $url = $this->apiBase.$path;
        $cache = $this->readCache();
        $headers = [
            'Accept' => 'application/vnd.github+json',
            'X-GitHub-Api-Version' => '2022-11-28',
            'User-Agent' => 'keystead-updater',
        ];
        if (null !== $this->token && '' !== $this->token) {
            $headers['Authorization'] = 'Bearer '.$this->token;
        }
        if (isset($cache[$url])) {
            $headers['If-None-Match'] = $cache[$url]['etag'];
        }

        try {
            $response = $this->client->request('GET', $url, ['headers' => $headers, 'timeout' => 20, 'max_duration' => 60]);
            $status = $response->getStatusCode();

            if (304 === $status && isset($cache[$url])) {
                $body = $cache[$url]['body'];
            } elseif (404 === $status) {
                return null;
            } elseif (200 === $status) {
                $body = $response->getContent();
                $etag = $response->getHeaders(false)['etag'][0] ?? null;
                if (null !== $etag) {
                    $cache[$url] = ['etag' => $etag, 'body' => $body];
                    $this->writeCache($cache);
                }
            } else {
                throw $this->httpError($response, $status);
            }
        } catch (ExceptionInterface $e) {
            throw UpdateFailed::at('check', 'Cannot reach GitHub: '.$e->getMessage(), $e);
        }

        try {
            $data = json_decode($body, true, 32, \JSON_THROW_ON_ERROR);
        } catch (\JsonException $e) {
            throw UpdateFailed::at('check', 'GitHub returned invalid JSON.', $e);
        }

        return \is_array($data) ? $data : null;
    }

    private function httpError(ResponseInterface $response, int $status): UpdateFailed
    {
        $headers = $response->getHeaders(false);
        if ((403 === $status || 429 === $status) && '0' === ($headers['x-ratelimit-remaining'][0] ?? null)) {
            $reset = (int) ($headers['x-ratelimit-reset'][0] ?? 0);

            return UpdateFailed::at('check', \sprintf('GitHub API rate limit exceeded; it resets at %s UTC. Configure a token to raise the limit.', gmdate('Y-m-d H:i', $reset)));
        }

        return UpdateFailed::at('check', \sprintf('GitHub API returned HTTP %d.', $status));
    }

    /**
     * @param array<array-key, mixed> $data
     */
    private function parse(array $data): ?AvailableRelease
    {
        $tag = $data['tag_name'] ?? null;
        if (true === ($data['draft'] ?? false) || !\is_string($tag) || 1 !== preg_match('/^v(.+)$/D', $tag, $m)) {
            return null;
        }
        try {
            $version = Version::fromString($m[1]);
        } catch (\InvalidArgumentException) {
            return null;
        }
        if ((true === ($data['prerelease'] ?? false)) !== $version->isPrerelease()) {
            return null;
        }

        $downloadPrefix = 'https://github.com/'.$this->repository.'/releases/download/'.$tag.'/';
        $apiPrefix = $this->apiBase.'/repos/'.$this->repository.'/releases/assets/';
        $assets = [];
        $rawAssets = $data['assets'] ?? [];
        foreach (\is_array($rawAssets) ? $rawAssets : [] as $asset) {
            if (!\is_array($asset)) {
                continue;
            }
            $name = $asset['name'] ?? null;
            $download = $asset['browser_download_url'] ?? null;
            $api = $asset['url'] ?? null;
            if (\is_string($name) && \is_string($download) && \is_string($api)
                && $download === $downloadPrefix.rawurlencode($name)
                && 1 === preg_match('/^\d+$/D', substr($api, \strlen($apiPrefix))) && str_starts_with($api, $apiPrefix)) {
                $assets[$name] = ['download' => $download, 'api' => $api];
            }
        }

        $published = $data['published_at'] ?? null;
        $publishedAt = \is_string($published) ? \DateTimeImmutable::createFromFormat('Y-m-d\TH:i:s\Z', $published, new \DateTimeZone('UTC')) : false;
        $notes = $data['body'] ?? '';

        return new AvailableRelease($version, $tag, \is_string($notes) ? $notes : '', false === $publishedAt ? null : $publishedAt, $assets);
    }

    /**
     * @return array<string, array{etag: string, body: string}>
     */
    private function readCache(): array
    {
        $raw = is_file($this->cacheFile) ? file_get_contents($this->cacheFile) : false;
        $data = false === $raw ? null : json_decode($raw, true);
        $cache = [];
        foreach (\is_array($data) ? $data : [] as $url => $entry) {
            if (\is_string($url) && \is_array($entry) && \is_string($entry['etag'] ?? null) && \is_string($entry['body'] ?? null)) {
                $cache[$url] = ['etag' => $entry['etag'], 'body' => $entry['body']];
            }
        }

        return $cache;
    }

    /**
     * @param array<string, array{etag: string, body: string}> $cache
     */
    private function writeCache(array $cache): void
    {
        $directory = \dirname($this->cacheFile);
        if (is_dir($directory) || @mkdir($directory, 0o755, true)) {
            @file_put_contents($this->cacheFile, json_encode($cache, \JSON_THROW_ON_ERROR), \LOCK_EX);
        }
    }
}
