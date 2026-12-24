<?php

declare(strict_types=1);

namespace Keystead\Backup;

/**
 * Layout of a tenant backup file (ADR 0042):
 *
 *     "KSBK" 0x01 | uint32 length | header JSON | frames
 *     frame:      uint32 length | secretstream message
 *
 * The first message (the manifest) authenticates the header bytes as
 * additional data; the last one carries the FINAL tag. Messages are JSON:
 * the manifest, batches of rows, and the row counts at the end. Values are
 * JSON scalars, or {"b": base64} for bytes.
 */
final class BackupFile
{
    public const string MAGIC = "KSBK\x01";
    public const string EXTENSION = '.ksbackup';
    private const int MAX_HEADER = 65536;
    /** Larger than any row: attachments are at most a few ten MiB encoded. */
    private const int MAX_FRAME = 268435456;

    /**
     * @param resource $handle
     *
     * @return string the header bytes, authenticated by the first message
     */
    public static function writeHeader($handle, BackupHeader $header): string
    {
        $json = $header->toJson();
        $bytes = self::MAGIC.pack('N', \strlen($json)).$json;
        self::write($handle, $bytes);

        return $bytes;
    }

    /**
     * @param resource $handle
     */
    public static function writeFrame($handle, string $ciphertext): void
    {
        self::write($handle, pack('N', \strlen($ciphertext)).$ciphertext);
    }

    /**
     * @param resource $handle
     *
     * @return array{BackupHeader, string}
     */
    public static function readHeader($handle): array
    {
        $magic = fread($handle, \strlen(self::MAGIC));
        if (self::MAGIC !== $magic) {
            throw new BackupInvalid('Not a Keystead tenant backup.');
        }
        $length = self::readLength($handle, self::MAX_HEADER);
        $json = self::readExactly($handle, $length ?? throw new BackupInvalid('The backup ends after its start.'));

        return [BackupHeader::fromJson($json), self::MAGIC.pack('N', $length).$json];
    }

    /**
     * @param resource $handle
     *
     * @return string|null null at the end of the file
     *
     * @phpstan-impure
     */
    public static function readFrame($handle): ?string
    {
        $length = self::readLength($handle, self::MAX_FRAME);

        return null === $length ? null : self::readExactly($handle, $length);
    }

    /**
     * @return string|int|float|bool|array{b: string}|null
     */
    public static function encodeValue(mixed $value, bool $binary): string|int|float|bool|array|null
    {
        if (\is_resource($value)) {
            $value = stream_get_contents($value);
            if (false === $value) {
                throw new \RuntimeException('Cannot read a binary column.');
            }
            $binary = true;
        }
        if (null === $value || \is_int($value) || \is_float($value) || \is_bool($value)) {
            return $value;
        }
        if (!\is_string($value)) {
            throw new \RuntimeException('Unexpected column value of type '.get_debug_type($value).'.');
        }

        return $binary || !mb_check_encoding($value, 'UTF-8') ? ['b' => base64_encode($value)] : $value;
    }

    public static function decodeValue(mixed $value): string|int|float|bool|null
    {
        if (null === $value || \is_string($value) || \is_int($value) || \is_float($value) || \is_bool($value)) {
            return $value;
        }
        if (\is_array($value) && 1 === \count($value) && isset($value['b']) && \is_string($value['b'])) {
            $bytes = base64_decode($value['b'], true);
            if (false !== $bytes) {
                return $bytes;
            }
        }
        throw new BackupInvalid('A value in the backup is damaged.');
    }

    /**
     * @param resource $handle
     */
    private static function write($handle, string $bytes): void
    {
        $length = \strlen($bytes);
        $written = 0;
        while ($written < $length) {
            $result = fwrite($handle, substr($bytes, $written));
            if (false === $result || 0 === $result) {
                throw new \RuntimeException('Cannot write the backup file (disk full?).');
            }
            $written += $result;
        }
    }

    /**
     * @param resource $handle
     */
    private static function readLength($handle, int $max): ?int
    {
        $bytes = fread($handle, 4);
        if ('' === $bytes || false === $bytes) {
            return null;
        }
        if (4 !== \strlen($bytes)) {
            throw new BackupInvalid('The backup is truncated.');
        }
        $length = unpack('N', $bytes)[1] ?? 0;
        if (!\is_int($length) || $length < 1 || $length > $max) {
            throw new BackupInvalid('The backup is damaged (invalid length).');
        }

        return $length;
    }

    /**
     * @param resource $handle
     */
    private static function readExactly($handle, int $length): string
    {
        $data = '';
        while (\strlen($data) < $length) {
            $chunk = fread($handle, max(1, min(1048576, $length - \strlen($data))));
            if (false === $chunk || '' === $chunk) {
                throw new BackupInvalid('The backup is truncated.');
            }
            $data .= $chunk;
        }

        return $data;
    }
}
