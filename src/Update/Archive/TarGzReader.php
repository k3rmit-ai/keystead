<?php

declare(strict_types=1);

namespace Keystead\Update\Archive;

/**
 * Minimal streaming reader for gzip-compressed ustar/pax archives.
 *
 * Deliberately strict: only regular files and directories are allowed,
 * every header checksum is verified, pax headers may only carry a small
 * set of harmless records, and truncated archives or archives without the
 * end-of-archive marker are rejected. Paths are returned raw; callers must
 * validate them with ArchivePathPolicy.
 */
final class TarGzReader
{
    private const int BLOCK = 512;
    private const int MAX_METADATA_BYTES = 65_536;
    private const int CHUNK = 65_536;

    /** pax records we understand; anything else (e.g. linkpath, sparse) is rejected. */
    private const array ALLOWED_PAX_KEYS = ['path', 'size', 'mtime', 'atime', 'ctime', 'uid', 'gid', 'uname', 'gname', 'comment'];

    /**
     * @param \Closure(TarEntry, \Closure(int): (string|false)): void $visitor
     *                                                                         receives each entry and a reader for its contents; unread data is skipped
     */
    public function walk(string $path, \Closure $visitor): void
    {
        $handle = $this->open($path);

        try {
            $this->readEntries($handle, $visitor);
        } finally {
            gzclose($handle);
        }
    }

    /**
     * @return resource
     */
    private function open(string $path)
    {
        $raw = is_file($path) ? fopen($path, 'r') : false;
        if (false === $raw) {
            throw UnsafeArchive::because('archive not found or unreadable');
        }
        $magic = fread($raw, 2);
        fclose($raw);
        if ("\x1f\x8b" !== $magic) {
            throw UnsafeArchive::because('not a gzip file');
        }

        $handle = gzopen($path, 'rb');
        if (false === $handle) {
            throw UnsafeArchive::because('cannot open archive');
        }

        return $handle;
    }

    /**
     * @param resource                                                $handle
     * @param \Closure(TarEntry, \Closure(int): (string|false)): void $visitor
     */
    private function readEntries($handle, \Closure $visitor): void
    {
        $zeroBlock = str_repeat("\0", self::BLOCK);
        $pendingPath = null;
        $pendingSize = null;

        while (true) {
            $header = $this->readExact($handle, self::BLOCK, true);
            if (null === $header) {
                throw UnsafeArchive::because('missing end-of-archive marker');
            }
            if ($zeroBlock === $header) {
                if ($zeroBlock !== $this->readExact($handle, self::BLOCK, true)) {
                    throw UnsafeArchive::because('missing end-of-archive marker');
                }

                return;
            }

            $this->verifyChecksum($header);
            $type = $header[156];
            $size = $this->octal(substr($header, 124, 12), 'size');
            $mode = $this->octal(substr($header, 100, 8), 'mode');
            $name = self::cString(substr($header, 0, 100));
            $prefix = self::cString(substr($header, 345, 155));
            if (str_starts_with(substr($header, 257, 6), 'ustar') && '' !== $prefix) {
                $name = $prefix.'/'.$name;
            }

            switch ($type) {
                case 'x':
                    foreach ($this->parsePax($this->readData($handle, $size)) as $key => $value) {
                        if ('path' === $key) {
                            $pendingPath = $value;
                        } elseif ('size' === $key) {
                            if (1 !== preg_match('/^\d{1,15}$/D', $value)) {
                                throw UnsafeArchive::because('invalid pax size');
                            }
                            $pendingSize = (int) $value;
                        }
                    }
                    continue 2;
                case 'g':
                    $this->parsePax($this->readData($handle, $size));
                    continue 2;
                case 'L':
                    $pendingPath = rtrim($this->readData($handle, $size), "\0");
                    continue 2;
                case '0':
                case "\0":
                    $entryType = TarEntryType::File;
                    break;
                case '5':
                    $entryType = TarEntryType::Directory;
                    break;
                default:
                    throw UnsafeArchive::because(\sprintf('unsupported entry type "%s"', addcslashes($type, "\0..\37\177..\377")));
            }

            $entrySize = $pendingSize ?? $size;
            $entry = new TarEntry($pendingPath ?? $name, $entryType, $mode, $entrySize);
            $pendingPath = null;
            $pendingSize = null;

            if (TarEntryType::Directory === $entryType && 0 !== $entrySize) {
                throw UnsafeArchive::because('directory entry with data');
            }

            $remaining = $entrySize;
            $read = function (int $max) use ($handle, &$remaining): string|false {
                if ($remaining <= 0) {
                    return false;
                }
                $chunk = $this->readExact($handle, max(1, min($max, $remaining)), false) ?? '';
                $remaining -= \strlen($chunk);

                return $chunk;
            };

            $visitor($entry, $read);

            while (false !== $read(self::CHUNK)) {
                // skip data the visitor did not consume
            }
            $this->skipPadding($handle, $entrySize);
        }
    }

    /**
     * @param resource $handle
     */
    private function readData($handle, int $size): string
    {
        if ($size > self::MAX_METADATA_BYTES) {
            throw UnsafeArchive::because('metadata header too large');
        }
        $data = 0 === $size ? '' : ($this->readExact($handle, $size, false) ?? '');
        $this->skipPadding($handle, $size);

        return $data;
    }

    /**
     * @param resource $handle
     */
    private function skipPadding($handle, int $size): void
    {
        $padding = (self::BLOCK - $size % self::BLOCK) % self::BLOCK;
        if ($padding > 0) {
            $this->readExact($handle, $padding, false);
        }
    }

    /**
     * @param resource $handle
     */
    private function readExact($handle, int $length, bool $allowEof): ?string
    {
        $buffer = '';
        while (\strlen($buffer) < $length) {
            $chunk = gzread($handle, $length - \strlen($buffer));
            if (false === $chunk || '' === $chunk) {
                if ($allowEof && '' === $buffer) {
                    return null;
                }
                throw UnsafeArchive::because('truncated archive');
            }
            $buffer .= $chunk;
        }

        return $buffer;
    }

    private function verifyChecksum(string $header): void
    {
        $stored = $this->octal(substr($header, 148, 8), 'checksum');
        $bytes = unpack('C*', substr_replace($header, '        ', 148, 8));
        if (false === $bytes || array_sum($bytes) !== $stored) {
            throw UnsafeArchive::because('header checksum mismatch');
        }
    }

    private function octal(string $field, string $name): int
    {
        if ('' !== $field && (\ord($field[0]) & 0x80) !== 0) {
            throw UnsafeArchive::because($name.' field uses unsupported binary encoding');
        }
        $digits = trim($field, "\0 ");
        if ('' === $digits) {
            return 0;
        }
        if (1 !== preg_match('/^[0-7]{1,12}$/D', $digits)) {
            throw UnsafeArchive::because('invalid '.$name.' field');
        }

        return (int) octdec($digits);
    }

    /**
     * @return array<string, string>
     */
    private function parsePax(string $data): array
    {
        $records = [];
        $offset = 0;
        $total = \strlen($data);
        while ($offset < $total) {
            $space = strpos($data, ' ', $offset);
            if (false === $space) {
                throw UnsafeArchive::because('malformed pax header');
            }
            $lengthField = substr($data, $offset, $space - $offset);
            if (1 !== preg_match('/^[1-9]\d{0,5}$/D', $lengthField)) {
                throw UnsafeArchive::because('malformed pax header');
            }
            $length = (int) $lengthField;
            $record = substr($data, $offset, $length);
            if (\strlen($record) !== $length || !str_ends_with($record, "\n")) {
                throw UnsafeArchive::because('malformed pax header');
            }
            $keyValue = substr($record, \strlen($lengthField) + 1, -1);
            $equals = strpos($keyValue, '=');
            if (false === $equals || 0 === $equals) {
                throw UnsafeArchive::because('malformed pax header');
            }
            $key = substr($keyValue, 0, $equals);
            if (!\in_array($key, self::ALLOWED_PAX_KEYS, true)) {
                throw UnsafeArchive::because(\sprintf('unsupported pax record "%s"', addcslashes($key, "\0..\37\177..\377")));
            }
            $records[$key] = substr($keyValue, $equals + 1);
            $offset += $length;
        }

        return $records;
    }

    private static function cString(string $field): string
    {
        $nul = strpos($field, "\0");

        return false === $nul ? $field : substr($field, 0, $nul);
    }
}
