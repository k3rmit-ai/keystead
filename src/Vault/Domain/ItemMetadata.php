<?php

declare(strict_types=1);

namespace Keystead\Vault\Domain;

/**
 * The searchable, unencrypted part of an item: title, user name, URL and
 * tags (decision: searchable metadata stays plaintext, ADR 0010). Secrets
 * never go here.
 */
final readonly class ItemMetadata
{
    public const int MAX_TITLE = 190;
    public const int MAX_USERNAME = 256;
    public const int MAX_URL = 2048;
    public const int MAX_TAGS = 20;
    public const int MAX_TAG = 50;

    /** URL schemes an item may link to; nothing that a browser would execute. */
    public const array URL_SCHEMES = ['http', 'https', 'ftp', 'ftps', 'sftp', 'ssh', 'rdp', 'vnc', 'smb', 'ldap', 'ldaps', 'telnet'];

    /** @var list<string> */
    public array $tags;

    /**
     * @param list<string> $tags
     */
    public function __construct(
        public string $title,
        public string $username = '',
        public string $url = '',
        array $tags = [],
    ) {
        Text::singleLine($title, self::MAX_TITLE, 'A title');
        Text::singleLine($username, self::MAX_USERNAME, 'A user name', allowEmpty: true);
        Text::singleLine($url, self::MAX_URL, 'A URL', allowEmpty: true);
        if ('' !== trim($url) && (1 !== preg_match('~^([a-z][a-z0-9+.-]*)://[^\s]+$~iD', trim($url), $m) || !\in_array(strtolower($m[1]), self::URL_SCHEMES, true))) {
            throw new \InvalidArgumentException('A URL starts with one of '.implode(', ', self::URL_SCHEMES).' followed by ://.');
        }
        if (\count($tags) > self::MAX_TAGS) {
            throw new \InvalidArgumentException(\sprintf('At most %d tags.', self::MAX_TAGS));
        }
        $clean = [];
        foreach ($tags as $tag) {
            $clean[mb_strtolower(Text::singleLine($tag, self::MAX_TAG, 'A tag'))] = Text::singleLine($tag, self::MAX_TAG, 'A tag');
        }
        $this->tags = array_values($clean);
    }

    public function trimmedTitle(): string
    {
        return trim($this->title);
    }

    public function trimmedUsername(): string
    {
        return trim($this->username);
    }

    public function trimmedUrl(): string
    {
        return trim($this->url);
    }
}
