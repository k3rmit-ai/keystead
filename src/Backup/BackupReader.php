<?php

declare(strict_types=1);

namespace Keystead\Backup;

use Keystead\Crypto\DecryptionFailed;
use Keystead\Crypto\SecretStream;

/**
 * Reads a tenant backup message by message, decrypting and authenticating
 * as it goes; nothing is trusted before the FINAL message has been read.
 */
final class BackupReader
{
    /** @var resource */
    private $handle;
    private readonly BackupHeader $header;
    private readonly string $headerBytes;

    public function __construct(string $path, private readonly BackupKey $keys)
    {
        $handle = @fopen($path, 'r');
        if (false === $handle) {
            throw new BackupInvalid(\sprintf('Cannot open %s.', $path));
        }
        $this->handle = $handle;
        [$this->header, $this->headerBytes] = BackupFile::readHeader($handle);
    }

    public function __destruct()
    {
        fclose($this->handle);
    }

    public function header(): BackupHeader
    {
        return $this->header;
    }

    /**
     * The manifest, then for each batch the table name and its rows (lists
     * of decoded values in the manifest's column order); returns the row
     * counts of the closing message.
     *
     * @param callable(list<array{name: string, columns: list<string>, binary: list<string>}>): void $onManifest
     * @param callable(string, list<list<string|int|float|bool|null>>): void                         $onRows
     *
     * @return array<string, int>
     */
    public function read(callable $onManifest, callable $onRows): array
    {
        rewind($this->handle);
        BackupFile::readHeader($this->handle);
        $stream = SecretStream::decryptor($this->keys->open($this->header), $this->header->streamHeader);
        $first = true;
        while (null !== ($frame = BackupFile::readFrame($this->handle))) {
            try {
                [$json, $final] = $stream->pull($frame, $first ? $this->headerBytes : '');
            } catch (DecryptionFailed $e) {
                throw new BackupInvalid('The backup was changed or is damaged.', 0, $e);
            }
            $message = self::decode($json);
            if ($first) {
                if ('manifest' !== ($message['type'] ?? null) || !\is_array($message['tables'] ?? null)) {
                    throw new BackupInvalid('The backup does not start with its manifest.');
                }
                $onManifest(self::tables($message['tables']));
                $first = false;
            } elseif ('rows' === ($message['type'] ?? null) && \is_string($message['table'] ?? null) && \is_array($message['rows'] ?? null)) {
                $rows = [];
                foreach ($message['rows'] as $row) {
                    if (!\is_array($row) || !array_is_list($row)) {
                        throw new BackupInvalid('A row in the backup is damaged.');
                    }
                    $rows[] = array_map(BackupFile::decodeValue(...), $row);
                }
                $onRows($message['table'], $rows);
            } elseif ('end' === ($message['type'] ?? null) && $final && \is_array($message['counts'] ?? null)) {
                if (null !== BackupFile::readFrame($this->handle)) {
                    throw new BackupInvalid('The backup has data after its end.');
                }
                $counts = [];
                foreach ($message['counts'] as $table => $count) {
                    if (!\is_string($table) || !\is_int($count)) {
                        throw new BackupInvalid('The row counts of the backup are damaged.');
                    }
                    $counts[$table] = $count;
                }

                return $counts;
            } else {
                throw new BackupInvalid('The backup contains an unexpected message.');
            }
        }

        throw new BackupInvalid('The backup is truncated: its end is missing.');
    }

    /**
     * @return array<mixed>
     */
    private static function decode(string $json): array
    {
        try {
            $message = json_decode($json, true, 16, \JSON_THROW_ON_ERROR);
        } catch (\JsonException $e) {
            throw new BackupInvalid('A message of the backup is damaged.', 0, $e);
        }
        if (!\is_array($message)) {
            throw new BackupInvalid('A message of the backup is damaged.');
        }

        return $message;
    }

    /**
     * @param array<mixed> $tables
     *
     * @return list<array{name: string, columns: list<string>, binary: list<string>}>
     */
    private static function tables(array $tables): array
    {
        $result = [];
        foreach ($tables as $table) {
            $name = \is_array($table) ? ($table['name'] ?? null) : null;
            $columns = \is_array($table) ? ($table['columns'] ?? null) : null;
            $binary = \is_array($table) ? ($table['binary'] ?? null) : null;
            if (!\is_string($name) || !self::isStringList($columns) || !self::isStringList($binary)) {
                throw new BackupInvalid('The manifest of the backup is damaged.');
            }
            /** @var list<string> $columns */
            /** @var list<string> $binary */
            $result[] = ['name' => $name, 'columns' => $columns, 'binary' => $binary];
        }

        return $result;
    }

    private static function isStringList(mixed $value): bool
    {
        return \is_array($value) && array_is_list($value) && [] === array_filter($value, static fn (mixed $v): bool => !\is_string($v));
    }
}
