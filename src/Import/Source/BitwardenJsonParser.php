<?php

declare(strict_types=1);

namespace Keystead\Import\Source;

/**
 * Unencrypted Bitwarden JSON exports (personal vault or organisation).
 * Password-protected exports are decrypted before (ImportController,
 * Crypto\PasswordProtectedJson, ADR 0044); exports encrypted with a
 * Bitwarden account key are refused.
 *
 * Logins and secure notes keep their type; cards, identities and SSH keys
 * become notes whose details are custom fields. Folders ("a/b" nests) or,
 * in organisation exports, the first collection become folders. Passkeys,
 * linked fields and deleted items are left out and counted.
 */
final class BitwardenJsonParser implements Parser
{
    private const int LOGIN = 1;
    private const int NOTE = 2;
    private const array DETAILS = [3 => 'card', 4 => 'identity', 5 => 'sshKey'];
    private const int FIELD_LINKED = 3;
    private const int MAX_OBJECTS = 100_000;

    public function parse(#[\SensitiveParameter] string $content): ParsedFile
    {
        // Decoding costs many times the file size: refuse files with far
        // more objects than MAX_ENTRIES items could need, before decoding.
        if (substr_count($content, '{') > self::MAX_OBJECTS) {
            throw new UnreadableFile(UnreadableFile::TOO_MANY);
        }
        try {
            $data = json_decode($content, true, 32, \JSON_THROW_ON_ERROR | \JSON_BIGINT_AS_STRING);
        } catch (\JsonException) {
            throw new UnreadableFile(UnreadableFile::MALFORMED);
        }
        if (!\is_array($data)) {
            throw new UnreadableFile(UnreadableFile::WRONG_FORMAT);
        }
        if (true === ($data['encrypted'] ?? false) || isset($data['encKeyValidation_DO_NOT_EDIT'])) {
            throw new UnreadableFile(UnreadableFile::ENCRYPTED);
        }
        if (!\is_array($data['items'] ?? null) || !array_is_list($data['items'])) {
            throw new UnreadableFile(UnreadableFile::WRONG_FORMAT);
        }
        $folders = self::names($data['folders'] ?? null);
        $collections = self::names($data['collections'] ?? null);

        $entries = [];
        $skipped = [];
        foreach ($data['items'] as $item) {
            if (!\is_array($item)) {
                throw new UnreadableFile(UnreadableFile::WRONG_FORMAT);
            }
            if (null !== ($item['deletedDate'] ?? null)) {
                $skipped['trash'] = ($skipped['trash'] ?? 0) + 1;
                continue;
            }
            $type = $item['type'] ?? null;
            if (!\is_int($type) || (self::LOGIN !== $type && self::NOTE !== $type && !isset(self::DETAILS[$type]))) {
                throw new UnreadableFile(UnreadableFile::WRONG_FORMAT);
            }

            $fields = [];
            foreach (\is_array($item['fields'] ?? null) ? $item['fields'] : [] as $field) {
                if (!\is_array($field)) {
                    continue;
                }
                if (self::FIELD_LINKED === ($field['type'] ?? null)) {
                    $skipped['linked_fields'] = ($skipped['linked_fields'] ?? 0) + 1;
                    continue;
                }
                $value = self::string($field['value'] ?? null);
                if ('' !== $value) {
                    $fields[] = ['name' => self::string($field['name'] ?? null), 'value' => $value];
                }
            }

            $login = self::LOGIN === $type && \is_array($item['login'] ?? null) ? $item['login'] : [];
            $urls = [];
            foreach (\is_array($login['uris'] ?? null) ? $login['uris'] : [] as $uri) {
                $value = trim(self::string(\is_array($uri) ? ($uri['uri'] ?? null) : null));
                if ('' !== $value) {
                    $urls[] = $value;
                }
            }
            if (\is_array($login['fido2Credentials'] ?? null) && [] !== $login['fido2Credentials']) {
                $skipped['passkeys'] = ($skipped['passkeys'] ?? 0) + \count($login['fido2Credentials']);
            }
            if (isset(self::DETAILS[$type]) && \is_array($item[self::DETAILS[$type]] ?? null)) {
                foreach ($item[self::DETAILS[$type]] as $name => $value) {
                    $value = self::string($value);
                    if (\is_string($name) && '' !== $value) {
                        $fields[] = ['name' => self::words($name), 'value' => $value];
                    }
                }
            }

            $folder = $folders[self::string($item['folderId'] ?? null)] ?? null;
            if (null === $folder && \is_array($item['collectionIds'] ?? null) && [] !== $item['collectionIds']) {
                $folder = $collections[self::string(reset($item['collectionIds']))] ?? null;
            }

            $entries[] = new RawEntry(
                self::LOGIN !== $type,
                null === $folder ? [] : Paths::split($folder, '/'),
                self::string($item['name'] ?? null),
                self::string($login['username'] ?? null),
                $urls,
                self::string($login['password'] ?? null),
                self::string($item['notes'] ?? null),
                self::string($login['totp'] ?? null),
                [],
                $fields,
            );
            if (\count($entries) > ParsedFile::MAX_ENTRIES) {
                throw new UnreadableFile(UnreadableFile::TOO_MANY);
            }
        }

        return new ParsedFile($entries, $skipped);
    }

    /**
     * @return array<string, string> id => name
     */
    private static function names(mixed $list): array
    {
        $names = [];
        foreach (\is_array($list) ? $list : [] as $entry) {
            if (\is_array($entry) && \is_string($entry['id'] ?? null) && \is_string($entry['name'] ?? null)) {
                $names[$entry['id']] = $entry['name'];
            }
        }

        return $names;
    }

    private static function string(mixed $value): string
    {
        return match (true) {
            \is_string($value) => $value,
            \is_int($value), \is_float($value) => (string) $value,
            \is_bool($value) => $value ? 'true' : 'false',
            default => '',
        };
    }

    /** "cardholderName" => "cardholder Name" (the planner turns it into a field name). */
    private static function words(string $name): string
    {
        return (string) preg_replace('/(?<=[a-z0-9])(?=[A-Z])/', ' ', $name);
    }
}
