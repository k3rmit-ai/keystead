<?php

declare(strict_types=1);

namespace Keystead\Tests\Support;

/**
 * Builds (possibly malicious) ustar/pax archives for tests.
 */
final class TarBuilder
{
    private string $data = '';

    public function file(string $name, string $content = '', int $mode = 0o644): self
    {
        return $this->entry($name, '0', $content, $mode);
    }

    public function directory(string $name, int $mode = 0o755): self
    {
        return $this->entry(rtrim($name, '/').'/', '5', '', $mode);
    }

    public function symlink(string $name, string $target): self
    {
        return $this->entry($name, '2', '', 0o777, $target);
    }

    public function hardlink(string $name, string $target): self
    {
        return $this->entry($name, '1', '', 0o644, $target);
    }

    public function device(string $name): self
    {
        return $this->entry($name, '3', '', 0o644);
    }

    /**
     * A pax extended header that applies to the next entry.
     *
     * @param array<string, string> $records
     */
    public function pax(array $records): self
    {
        $body = '';
        foreach ($records as $key => $value) {
            $body .= self::paxRecord($key, $value);
        }

        return $this->entry('PaxHeaders/next', 'x', $body, 0o644);
    }

    public function gnuLongName(string $name): self
    {
        return $this->entry('././@LongLink', 'L', $name."\0", 0o644);
    }

    public function raw(string $bytes): self
    {
        $this->data .= $bytes;

        return $this;
    }

    public function entry(string $name, string $type, string $content, int $mode, string $linkname = ''): self
    {
        $this->data .= self::header($name, $type, \strlen($content), $mode, $linkname);
        $this->data .= $content.str_repeat("\0", (512 - \strlen($content) % 512) % 512);

        return $this;
    }

    public function tar(bool $withEndMarker = true): string
    {
        return $this->data.($withEndMarker ? str_repeat("\0", 1024) : '');
    }

    public function writeTo(string $path, bool $withEndMarker = true): string
    {
        file_put_contents($path, (string) gzencode($this->tar($withEndMarker), 6));

        return $path;
    }

    public static function header(string $name, string $type, int $size, int $mode, string $linkname = '', string $prefix = ''): string
    {
        $header = str_pad(substr($name, 0, 100), 100, "\0")
            .\sprintf('%07o', $mode)."\0"
            .\sprintf('%07o', 0)."\0"
            .\sprintf('%07o', 0)."\0"
            .\sprintf('%011o', $size)."\0"
            .\sprintf('%011o', 0)."\0"
            .'        '
            .$type
            .str_pad($linkname, 100, "\0")
            ."ustar\0".'00'
            .str_repeat("\0", 32)
            .str_repeat("\0", 32)
            .str_repeat("\0", 8)
            .str_repeat("\0", 8)
            .str_pad($prefix, 155, "\0")
            .str_repeat("\0", 12);

        return self::withChecksum($header);
    }

    /** Recomputes the header checksum after a test modified header bytes. */
    public static function withChecksum(string $header): string
    {
        $bytes = unpack('C*', substr_replace($header, '        ', 148, 8));
        $checksum = array_sum(false === $bytes ? [] : $bytes);

        return substr_replace($header, \sprintf('%06o', $checksum)."\0 ", 148, 8);
    }

    private static function paxRecord(string $key, string $value): string
    {
        $payload = ' '.$key.'='.$value."\n";
        $length = \strlen($payload) + 1;
        while (\strlen((string) $length) + \strlen($payload) !== $length) {
            $length = \strlen((string) $length) + \strlen($payload);
        }

        return $length.$payload;
    }
}
