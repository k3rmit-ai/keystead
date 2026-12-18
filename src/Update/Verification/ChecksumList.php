<?php

declare(strict_types=1);

namespace Keystead\Update\Verification;

/**
 * A parsed SHA256SUMS file as written by `sha256sum`.
 *
 * Only plain file names are allowed (no directories, no traversal) and every
 * name may appear only once.
 */
final readonly class ChecksumList
{
    private const string LINE = '/^([0-9a-f]{64}) [ *]([^\/\\\\\x00-\x1F\x7F]+)$/D';

    /**
     * @param array<string, string> $hashes name => lowercase hex SHA-256
     */
    private function __construct(private array $hashes)
    {
    }

    public static function fromString(string $contents): self
    {
        $hashes = [];
        foreach (explode("\n", rtrim(str_replace("\r\n", "\n", $contents), "\n")) as $line) {
            if (1 !== preg_match(self::LINE, $line, $m)) {
                throw self::malformed('invalid line');
            }
            [, $hash, $name] = $m;
            if ('.' === $name || '..' === $name) {
                throw self::malformed('invalid file name');
            }
            if (\array_key_exists($name, $hashes)) {
                throw self::malformed('duplicate file name');
            }
            $hashes[$name] = $hash;
        }

        return new self($hashes);
    }

    public function hashFor(string $name): string
    {
        return $this->hashes[$name] ?? throw VerificationFailed::because(VerificationError::MissingChecksum, \sprintf('No checksum for "%s".', $name));
    }

    /**
     * @return list<string>
     */
    public function names(): array
    {
        return array_map(strval(...), array_keys($this->hashes));
    }

    private static function malformed(string $reason): VerificationFailed
    {
        return VerificationFailed::because(VerificationError::MalformedChecksums, 'Malformed SHA256SUMS: '.$reason.'.');
    }
}
