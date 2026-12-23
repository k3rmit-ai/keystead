<?php

declare(strict_types=1);

namespace Keystead\Identity\Password;

use Psr\Log\LoggerInterface;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Contracts\HttpClient\Exception\ExceptionInterface;
use Symfony\Contracts\HttpClient\HttpClientInterface;

/**
 * Checks new passwords against known breaches (ASVS 6.2.12, ADR 0036).
 * KEYSTEAD_BREACHED_PASSWORDS:
 *
 * - "off" (default): no check.
 * - "online": Have I Been Pwned's range API with k-anonymity: only the first
 *   five characters of the password's SHA-1 leave the server, with padded
 *   answers so their size reveals nothing.
 * - a path: a local file of upper-case SHA-1 hashes, one per line and
 *   sorted, optionally followed by ":count" (the Pwned Passwords download
 *   format); searched in place.
 *
 * When the check cannot be made (network, missing file), the password is
 * not refused and a warning is logged: the policy checks still apply.
 */
final readonly class BreachedPasswords
{
    public const string API = 'https://api.pwnedpasswords.com/range/';

    public function __construct(
        #[Autowire(service: 'keystead.pwned_http_client')]
        private HttpClientInterface $http,
        private LoggerInterface $logger,
        #[Autowire('%env(resolve:KEYSTEAD_BREACHED_PASSWORDS)%')]
        private string $mode = 'off',
    ) {
    }

    /** Whether checks ask the online service (rather than a local list). */
    public function isOnline(): bool
    {
        return 'online' === $this->mode;
    }

    public function enabled(): bool
    {
        return 'off' !== $this->mode && '' !== trim($this->mode);
    }

    /**
     * @return bool|null true when the password is known from a breach, null when the check could not be made or is off
     */
    public function isBreached(#[\SensitiveParameter] string $password): ?bool
    {
        if (!$this->enabled()) {
            return null;
        }
        $hash = strtoupper(sha1($password));

        return 'online' === $this->mode ? $this->online($hash) : $this->file($hash, $this->mode);
    }

    private function online(string $hash): ?bool
    {
        try {
            $response = $this->http->request('GET', self::API.substr($hash, 0, 5), [
                'headers' => ['Add-Padding' => 'true', 'User-Agent' => 'Keystead'],
                'timeout' => 3,
                'max_duration' => 5,
            ]);
            $body = $response->getContent();
        } catch (ExceptionInterface $e) {
            $this->logger->warning('Breached password check unavailable', ['exception' => $e::class]);

            return null;
        }
        $suffix = substr($hash, 5);
        foreach (explode("\n", $body) as $line) {
            $parts = explode(':', trim($line), 2);
            $count = (int) ($parts[1] ?? '0');
            // Padding entries have the count 0.
            if (hash_equals($suffix, strtoupper($parts[0])) && $count > 0) {
                return true;
            }
        }

        return false;
    }

    /**
     * Binary search in a sorted file of variable-length lines.
     */
    private function file(string $hash, string $path): ?bool
    {
        $handle = is_file($path) && is_readable($path) ? fopen($path, 'r') : false;
        if (false === $handle) {
            $this->logger->warning('Breached password list unreadable', ['path' => $path]);

            return null;
        }
        try {
            $size = fstat($handle)['size'] ?? 0;
            $low = 0;
            $high = $size;
            while ($low < $high) {
                $middle = intdiv($low + $high, 2);
                if ($middle > 0) {
                    // From the byte before: a line starting exactly at
                    // $middle is not skipped.
                    fseek($handle, $middle - 1);
                    fgets($handle);
                } else {
                    fseek($handle, 0);
                }
                $start = ftell($handle);
                $line = fgets($handle);
                if (false === $line || false === $start) {
                    $high = $middle;
                    continue;
                }
                $candidate = strtoupper(substr(trim($line), 0, 40));
                $comparison = strcmp($candidate, $hash);
                if (0 === $comparison) {
                    return true;
                }
                if ($comparison < 0) {
                    $low = $start + \strlen($line);
                } else {
                    $high = $middle;
                }
            }

            return false;
        } finally {
            fclose($handle);
        }
    }
}
