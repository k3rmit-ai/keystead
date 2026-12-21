<?php

declare(strict_types=1);

namespace Keystead\Import;

use Keystead\Import\Source\ParsedFile;
use Keystead\Import\Source\RawEntry;
use Keystead\Vault\Domain\Folder;
use Keystead\Vault\Domain\ImportedItem;
use Keystead\Vault\Domain\ItemMetadata;
use Keystead\Vault\Domain\ItemType;
use Keystead\Vault\Domain\SecretFields;
use Keystead\Vault\Vault;

/**
 * Applies Keystead's rules to parsed entries.
 *
 * Adjustments that lose nothing that matters are warnings: line breaks in
 * a title become spaces, a missing title is derived, "example.com" or "10.0.0.1"
 * gets https://, a URL Keystead cannot link to, or with credentials in it
 * (user info, token parameters), is kept as a secret field, tags
 * beyond the limits are dropped. Everything else that does not fit (a
 * title or value too long, too many fields, folders too deep) is an error
 * and blocks the import: nothing is cut silently.
 *
 * Secret fields: password, notes, totp, further URLs (url_2, url_3, ...),
 * then custom fields under names derived from their labels.
 */
final class Planner
{
    public const string UNTITLED = 'Untitled';
    public const string UNNAMED_FOLDER = 'Unnamed folder';

    private const array RESERVED = ['password', 'notes', 'totp', 'url', 'username'];

    public function plan(ParsedFile $file, bool $keepFolders): ImportPlan
    {
        $entries = [];
        $folders = [];
        foreach ($file->entries as $index => $raw) {
            $entry = $this->entry($index + 1, $raw, $keepFolders);
            $entries[] = $entry;
            $key = '';
            foreach ($entry->path as $name) {
                $key .= "\0".$name;
                $folders[$key] = true;
            }
        }

        return new ImportPlan($entries, $file->skipped, \count($folders));
    }

    private function entry(int $number, RawEntry $raw, bool $keepFolders): PlannedEntry
    {
        $warnings = [];
        $error = null;

        $path = [];
        if ($keepFolders) {
            foreach ($raw->path as $name) {
                $clean = self::line($name);
                $path[] = '' === $clean ? self::UNNAMED_FOLDER : $clean;
                if (mb_strlen($clean) > Folder::MAX_NAME_LENGTH) {
                    $error ??= 'folder_name_too_long';
                }
            }
            if (\count($path) > Vault::MAX_DEPTH) {
                $error ??= 'too_deep';
            }
        }

        $username = self::line($raw->username);
        if ($username !== trim($raw->username)) {
            $warnings[] = 'line_breaks';
        }
        if (mb_strlen($username) > ItemMetadata::MAX_USERNAME) {
            $error ??= 'username_too_long';
        }

        $secrets = [];
        $url = '';
        $urls = $raw->urls;
        if ($raw->note) {
            if ('' !== $username) {
                $secrets['username'] = $username;
                $username = '';
            }
            foreach ($urls as $extra) {
                $secrets[isset($secrets['url']) ? self::fieldName('url', $secrets, 2) : 'url'] = $extra;
            }
            $urls = [];
        } elseif ([] !== $urls) {
            $candidate = trim(array_shift($urls));
            if (!self::linkable($candidate) && 1 === preg_match('~^([a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,}|\d{1,3}(\.\d{1,3}){3}|localhost)(:\d+)?(/\S*)?$~iD', $candidate) && self::linkable('https://'.$candidate)) {
                $candidate = 'https://'.$candidate;
                $warnings[] = 'url_scheme_added';
            }
            if (self::linkable($candidate) && self::hasCredentials($candidate)) {
                // Metadata is stored in plain text and searchable: not with a password in it.
                $secrets['url'] = $candidate;
                $warnings[] = 'url_with_credentials';
            } elseif (self::linkable($candidate)) {
                $url = $candidate;
            } else {
                $secrets['url'] = $candidate;
                $warnings[] = 'url_kept_as_field';
            }
        }

        $title = self::line($raw->title);
        if ($title !== trim($raw->title) && !\in_array('line_breaks', $warnings, true)) {
            $warnings[] = 'line_breaks';
        }
        if ('' === $title) {
            $host = '' === $url ? null : parse_url($url, \PHP_URL_HOST);
            $title = match (true) {
                '' !== self::line($raw->username) => self::line($raw->username),
                \is_string($host) && '' !== $host => $host,
                default => self::UNTITLED,
            };
            $title = mb_substr($title, 0, ItemMetadata::MAX_TITLE);
            $warnings[] = 'title_derived';
        }
        if (mb_strlen($title) > ItemMetadata::MAX_TITLE) {
            $error ??= 'title_too_long';
        }

        $tags = [];
        $tagsDropped = false;
        foreach ($raw->tags as $tag) {
            $tag = self::line($tag);
            if ('' === $tag) {
                continue;
            }
            if (mb_strlen($tag) > ItemMetadata::MAX_TAG || \count($tags) >= ItemMetadata::MAX_TAGS) {
                $tagsDropped = true;
                continue;
            }
            $tags[mb_strtolower($tag)] ??= $tag;
        }
        if ($tagsDropped) {
            $warnings[] = 'tags_dropped';
        }

        foreach (['password' => $raw->password(), 'notes' => str_replace(["\r\n", "\r"], "\n", $raw->notes()), 'totp' => trim($raw->totp())] as $name => $value) {
            if ('' !== $value) {
                $secrets[$name] = $value;
            }
        }
        foreach ($urls as $extra) {
            $secrets[self::fieldName('url', $secrets, 2)] = $extra;
        }
        // Checked before naming: naming many same-named fields costs quadratic time.
        if (\count($raw->fields()) > SecretFields::MAX_FIELDS) {
            $error ??= 'too_many_fields';
        } else {
            foreach ($raw->fields() as $field) {
                $secrets[self::fieldName($field['name'], $secrets)] = $field['value'];
            }
        }
        if (\count($secrets) > SecretFields::MAX_FIELDS) {
            $error ??= 'too_many_fields';
        }
        foreach ($secrets as $value) {
            if (\strlen($value) > SecretFields::MAX_VALUE_BYTES) {
                $error ??= 'value_too_large';
            }
        }

        $item = null;
        if (null === $error) {
            try {
                $item = new ImportedItem(
                    $path,
                    $raw->note ? ItemType::Note : ItemType::Login,
                    new ItemMetadata($title, $username, $url, array_values($tags)),
                    new SecretFields($secrets),
                );
            } catch (\InvalidArgumentException) {
                $error = 'invalid';
            }
        }

        return new PlannedEntry($number, $path, $title, $username, $url, $raw->note, array_keys($secrets), array_values(array_unique($warnings)), $error, $item);
    }

    /**
     * Single-line text: control and format characters and line breaks
     * become spaces, runs of whitespace one space.
     */
    private static function line(string $value): string
    {
        return trim((string) preg_replace(['/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]+/u', '/\s{2,}/u'], [' ', ' '], $value));
    }

    private static function hasCredentials(string $url): bool
    {
        $parts = parse_url($url);
        if (!\is_array($parts)) {
            return true;
        }

        return isset($parts['user']) || isset($parts['pass'])
            || 1 === preg_match('/(^|&)(password|passwd|pwd|pass|token|access_token|api_key|apikey|key|secret|auth|sig|signature)=/i', $parts['query'] ?? '');
    }

    private static function linkable(string $url): bool
    {
        if ('' === $url) {
            return false;
        }
        try {
            new ItemMetadata('x', '', $url);

            return true;
        } catch (\InvalidArgumentException) {
            return false;
        }
    }

    /**
     * A secret field name for $label: lower-case ASCII letters, digits and
     * underscores, starting with a letter, not yet taken (suffix _2, _3, ...).
     *
     * @param array<string, string> $taken
     */
    private static function fieldName(string $label, array $taken, int $first = 0): string
    {
        $base = strtr(mb_strtolower(trim($label)), ['ä' => 'ae', 'ö' => 'oe', 'ü' => 'ue', 'ß' => 'ss', 'é' => 'e', 'è' => 'e', 'à' => 'a', 'ç' => 'c']);
        $base = trim((string) preg_replace('/[^a-z0-9]+/', '_', $base), '_');
        if ('' === $base) {
            $base = 'field';
        } elseif (1 !== preg_match('/^[a-z]/', $base)) {
            $base = 'field_'.$base;
        }
        $base = substr($base, 0, 56);
        if (0 === $first && !isset($taken[$base]) && !\in_array($base, self::RESERVED, true)) {
            return $base;
        }
        for ($n = max(2, $first);; ++$n) {
            if (!isset($taken[$base.'_'.$n])) {
                return $base.'_'.$n;
            }
        }
    }
}
