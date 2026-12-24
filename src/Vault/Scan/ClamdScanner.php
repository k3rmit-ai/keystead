<?php

declare(strict_types=1);

namespace Keystead\Vault\Scan;

use Symfony\Component\DependencyInjection\Attribute\Autowire;

/**
 * Scans with ClamAV's daemon over its INSTREAM command (ADR 0046):
 * KEYSTEAD_CLAMAV is "tcp://host:port" or "unix:///path/clamd.sock"; empty
 * switches scanning off. The content is sent in chunks of at most 1 MiB,
 * each with a 4-byte length, and a zero length ends it; clamd answers
 * "stream: OK", "stream: <signature> FOUND" or an error. Anything else,
 * a timeout or no connection counts as "unavailable".
 */
final class ClamdScanner implements AttachmentScanner
{
    private const int CHUNK = 1048576;

    /** @var \Closure(): resource */
    private readonly \Closure $connect;

    /**
     * @param (\Closure(): resource)|null $connect for tests: opens the connection to clamd
     */
    public function __construct(
        #[Autowire('%env(KEYSTEAD_CLAMAV)%')]
        private readonly string $address,
        #[Autowire('%env(int:KEYSTEAD_CLAMAV_TIMEOUT)%')]
        private readonly int $timeout = 30,
        ?\Closure $connect = null,
    ) {
        $this->connect = $connect ?? $this->open(...);
    }

    public function enabled(): bool
    {
        return '' !== trim($this->address);
    }

    public function scan(#[\SensitiveParameter] string $content): ScanResult
    {
        if (!$this->enabled()) {
            return ScanResult::off();
        }
        try {
            $socket = ($this->connect)();
        } catch (\RuntimeException $e) {
            return ScanResult::unavailable($e->getMessage());
        }
        try {
            stream_set_timeout($socket, $this->timeout);
            self::write($socket, "zINSTREAM\0");
            $length = \strlen($content);
            for ($offset = 0; $offset < $length; $offset += self::CHUNK) {
                $chunk = substr($content, $offset, self::CHUNK);
                self::write($socket, pack('N', \strlen($chunk)).$chunk);
            }
            self::write($socket, pack('N', 0));
            // Replies to z-commands end with a NUL byte; clamd closes the connection after it.
            $reply = '';
            while (!str_contains($reply, "\0") && \strlen($reply) < 4096 && !feof($socket)) {
                $chunk = fread($socket, 4096);
                if (stream_get_meta_data($socket)['timed_out']) {
                    return ScanResult::unavailable('clamd did not answer in time.');
                }
                if (false === $chunk || '' === $chunk) {
                    break;
                }
                $reply .= $chunk;
            }
        } catch (\RuntimeException $e) {
            return ScanResult::unavailable($e->getMessage());
        } finally {
            fclose($socket);
        }

        return self::parse($reply);
    }

    public static function parse(string $reply): ScanResult
    {
        $reply = trim($reply, "\0\r\n ");
        if (1 === preg_match('/^stream: OK$/D', $reply)) {
            return ScanResult::clean();
        }
        if (1 === preg_match('/^stream: (.+) FOUND$/D', $reply, $match)) {
            return ScanResult::infected($match[1]);
        }

        return ScanResult::unavailable('' === $reply ? 'clamd sent no answer.' : 'clamd answered: '.mb_substr($reply, 0, 80));
    }

    /**
     * @return resource
     */
    private function open()
    {
        $address = trim($this->address);
        if (1 !== preg_match('#^(tcp://[^/\s]+:\d{1,5}|unix:///[^\s]+)$#D', $address)) {
            throw new \RuntimeException('KEYSTEAD_CLAMAV must be tcp://host:port or unix:///path.');
        }
        $socket = @stream_socket_client($address, $errno, $error, min($this->timeout, 10));
        if (false === $socket) {
            throw new \RuntimeException(\sprintf('clamd is not reachable (%s).', '' === $error ? (string) $errno : $error));
        }

        return $socket;
    }

    /**
     * @param resource $socket
     */
    private static function write($socket, string $bytes): void
    {
        $length = \strlen($bytes);
        for ($written = 0; $written < $length;) {
            $result = @fwrite($socket, substr($bytes, $written));
            if (false === $result || 0 === $result) {
                throw new \RuntimeException('The connection to clamd broke off.');
            }
            $written += $result;
        }
    }
}
