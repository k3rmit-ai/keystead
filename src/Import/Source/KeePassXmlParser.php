<?php

declare(strict_types=1);

namespace Keystead\Import\Source;

/**
 * "KeePass XML (2.x)" exports, as written by KeePass 2 and KeePassXC.
 *
 * Groups become folders (the root group itself does not), entries become
 * logins. Title, UserName, Password, URL and Notes map to their Keystead
 * fields, a TOTP setting ("otp" or "TimeOtp-Secret-Base32") to totp, every
 * other string to a custom field. Attachments, entry history and the
 * recycle bin are left out and counted.
 *
 * Hardened against hostile XML: a document type declaration is refused
 * outright (no entity expansion of any kind), the network is off, and the
 * size is capped before parsing (ImportFormat::MAX_BYTES).
 */
final class KeePassXmlParser implements Parser
{
    private const array STANDARD = ['Title', 'UserName', 'Password', 'URL', 'Notes'];
    private const array TOTP = ['otp', 'TimeOtp-Secret-Base32'];
    private const int MAX_ELEMENTS = 250_000;

    /** @var array<string, int> */
    private array $skipped = [];

    public function parse(#[\SensitiveParameter] string $content): ParsedFile
    {
        if (1 === preg_match('/<!DOCTYPE/i', $content)) {
            throw new UnreadableFile(UnreadableFile::DOCTYPE);
        }
        // The DOM costs many times the file size: refuse files with far
        // more elements than MAX_ENTRIES entries could need, before parsing.
        if (substr_count($content, '<') > self::MAX_ELEMENTS) {
            throw new UnreadableFile(UnreadableFile::TOO_MANY);
        }
        $document = new \DOMDocument();
        $previous = libxml_use_internal_errors(true);
        try {
            $loaded = $document->loadXML($content, \LIBXML_NONET | \LIBXML_COMPACT);
        } finally {
            libxml_clear_errors();
            libxml_use_internal_errors($previous);
        }
        if (!$loaded) {
            throw new UnreadableFile(UnreadableFile::MALFORMED);
        }
        if (null !== $document->doctype) {
            throw new UnreadableFile(UnreadableFile::DOCTYPE);
        }
        $root = $document->documentElement;
        if (null === $root || 'KeePassFile' !== $root->nodeName) {
            throw new UnreadableFile(UnreadableFile::WRONG_FORMAT);
        }
        $meta = self::child($root, 'Meta');
        $recycleBin = null;
        if (null !== $meta && 'False' !== self::text($meta, 'RecycleBinEnabled')) {
            $recycleBin = self::text($meta, 'RecycleBinUUID');
        }
        $top = self::child($root, 'Root');
        $rootGroup = null === $top ? null : self::child($top, 'Group');
        if (null === $rootGroup) {
            throw new UnreadableFile(UnreadableFile::WRONG_FORMAT);
        }

        $this->skipped = [];
        $entries = [];
        $this->walk($rootGroup, [], $recycleBin, $entries, 0);

        return new ParsedFile($entries, $this->skipped);
    }

    /**
     * @param list<string>   $path
     * @param list<RawEntry> $entries
     */
    private function walk(\DOMElement $group, array $path, ?string $recycleBin, array &$entries, int $depth): void
    {
        if ($depth > 200) {
            throw new UnreadableFile(UnreadableFile::MALFORMED);
        }
        foreach ($group->childNodes as $node) {
            if (!$node instanceof \DOMElement) {
                continue;
            }
            if ('Entry' === $node->nodeName) {
                $entries[] = $this->entry($node, $path);
                if (\count($entries) > ParsedFile::MAX_ENTRIES) {
                    throw new UnreadableFile(UnreadableFile::TOO_MANY);
                }
            } elseif ('Group' === $node->nodeName) {
                if (null !== $recycleBin && '' !== $recycleBin && self::text($node, 'UUID') === $recycleBin) {
                    $this->skip('recycle_bin', $node->getElementsByTagName('Entry')->length - self::historyEntries($node));
                    continue;
                }
                $this->walk($node, [...$path, self::text($node, 'Name')], $recycleBin, $entries, $depth + 1);
            }
        }
    }

    /**
     * @param list<string> $path
     */
    private function entry(\DOMElement $entry, array $path): RawEntry
    {
        $standard = array_fill_keys(self::STANDARD, '');
        $totp = '';
        $fields = [];
        foreach ($entry->childNodes as $node) {
            if (!$node instanceof \DOMElement) {
                continue;
            }
            if ('Binary' === $node->nodeName) {
                $this->skip('attachments', 1);
            } elseif ('History' === $node->nodeName) {
                $this->skip('history', self::children($node, 'Entry'));
            }
            if ('String' !== $node->nodeName) {
                continue;
            }
            $key = self::text($node, 'Key');
            $value = self::text($node, 'Value');
            if (\array_key_exists($key, $standard)) {
                $standard[$key] = $value;
            } elseif (\in_array($key, self::TOTP, true) && '' === $totp) {
                $totp = $value;
            } elseif ('' !== $value) {
                $fields[] = ['name' => $key, 'value' => $value];
            }
        }
        $url = trim($standard['URL']);

        return new RawEntry(
            false,
            $path,
            $standard['Title'],
            $standard['UserName'],
            '' === $url ? [] : [$url],
            $standard['Password'],
            $standard['Notes'],
            $totp,
            Paths::tags(self::text($entry, 'Tags')),
            $fields,
        );
    }

    private function skip(string $kind, int $count): void
    {
        $this->skipped[$kind] = ($this->skipped[$kind] ?? 0) + $count;
    }

    private static function child(\DOMElement $parent, string $name): ?\DOMElement
    {
        foreach ($parent->childNodes as $node) {
            if ($node instanceof \DOMElement && $name === $node->nodeName) {
                return $node;
            }
        }

        return null;
    }

    private static function children(\DOMElement $parent, string $name): int
    {
        $count = 0;
        foreach ($parent->childNodes as $node) {
            if ($node instanceof \DOMElement && $name === $node->nodeName) {
                ++$count;
            }
        }

        return $count;
    }

    private static function text(\DOMElement $parent, string $name): string
    {
        return self::child($parent, $name)->textContent ?? '';
    }

    /** Entries inside History elements below $group (old versions, not entries). */
    private static function historyEntries(\DOMElement $group): int
    {
        $count = 0;
        foreach ($group->getElementsByTagName('History') as $history) {
            $count += self::children($history, 'Entry');
        }

        return $count;
    }
}
