<?php

declare(strict_types=1);

namespace Keystead\Import;

use Psr\Log\LoggerInterface;
use Symfony\Component\Messenger\Attribute\AsMessageHandler;

/**
 * Parses uploads outside the web server (ASVS V15.2.5): in the worker, a
 * separate process with its own memory limit (MEMORY_LIMIT while parsing),
 * so a hostile file can at worst stop that worker, which systemd or Docker
 * restarts; the job then fails as "crashed" instead of being parsed again.
 * Failures are recorded on the job, never retried.
 */
#[AsMessageHandler]
final readonly class ParseImportHandler
{
    public const string MEMORY_LIMIT = '512M';

    public function __construct(
        private Staging $staging,
        private LoggerInterface $logger,
    ) {
    }

    public function __invoke(ParseImport $message): void
    {
        $previous = \ini_get('memory_limit');
        if ('-1' === $previous || self::bytes($previous) > self::bytes(self::MEMORY_LIMIT)) {
            ini_set('memory_limit', self::MEMORY_LIMIT);
        }
        try {
            $this->staging->parse($message->jobId, $message->key);
        } catch (\Throwable $e) {
            $this->logger->error('Import parsing failed', ['exception_class' => $e::class]);
            $this->staging->fail($message->jobId, 'failed');
        } finally {
            ini_set('memory_limit', $previous);
        }
    }

    private static function bytes(string $value): int
    {
        $value = trim($value);
        $number = (int) $value;

        return match (strtoupper(substr($value, -1))) {
            'G' => $number * 1024 ** 3,
            'M' => $number * 1024 ** 2,
            'K' => $number * 1024,
            default => $number,
        };
    }
}
