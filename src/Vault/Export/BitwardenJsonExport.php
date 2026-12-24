<?php

declare(strict_types=1);

namespace Keystead\Vault\Export;

use Keystead\Vault\Domain\CustomFields;
use Keystead\Vault\Domain\FieldKind;
use Keystead\Vault\Domain\Item;
use Keystead\Vault\Domain\ItemTemplate;
use Keystead\Vault\Domain\ItemType;
use Keystead\Vault\Domain\SecretFields;

/**
 * Writes items as an unencrypted Bitwarden JSON export, which Bitwarden
 * and Keystead's import read (ADR 0044). Logins (and servers) become
 * Bitwarden logins, cards cards; every other type becomes a secure note
 * whose details are custom fields (hidden for secret fields). Folders keep
 * their path ("a/b"). Tags and attachments are not part of the format.
 */
final class BitwardenJsonExport
{
    private const int LOGIN = 1;
    private const int NOTE = 2;
    private const int CARD = 3;
    private const int FIELD_TEXT = 0;
    private const int FIELD_HIDDEN = 1;

    /**
     * @param list<array{folder: string, item: Item, secrets: SecretFields}> $entries
     */
    public static function build(array $entries): string
    {
        /** @var array<int|string, string> $folders a path like "123" becomes an int key */
        $folders = [];
        $items = [];
        foreach ($entries as $entry) {
            $folderId = null;
            if ('' !== $entry['folder']) {
                $folderId = $folders[$entry['folder']] ??= self::id('folder:'.$entry['folder']);
            }
            $items[] = self::item($entry['item'], $entry['secrets'], $folderId);
        }
        $folderList = [];
        foreach ($folders as $name => $id) {
            $folderList[] = ['id' => $id, 'name' => (string) $name];
        }

        return json_encode(['encrypted' => false, 'folders' => $folderList, 'items' => $items], \JSON_THROW_ON_ERROR | \JSON_PRETTY_PRINT | \JSON_UNESCAPED_SLASHES | \JSON_UNESCAPED_UNICODE)."\n";
    }

    /**
     * @return array<string, mixed>
     */
    private static function item(Item $item, SecretFields $secrets, ?string $folderId): array
    {
        $type = $item->type();
        $template = ItemTemplate::of($type);
        $metadata = $item->metadata();
        $notes = $secrets->get('notes');
        $fields = [];
        $used = ['notes'];
        $result = [
            'id' => self::id('item:'.$item->id()),
            'organizationId' => null,
            'folderId' => $folderId,
            'name' => $metadata->trimmedTitle(),
            'notes' => null === $notes || '' === $notes ? null : $notes,
            'favorite' => false,
            'reprompt' => 0,
        ];

        if (ItemType::Login === $type || ItemType::Server === $type) {
            $used = [...$used, 'password', 'totp'];
            $result['type'] = self::LOGIN;
            $result['login'] = [
                'username' => '' === $metadata->trimmedUsername() ? null : $metadata->trimmedUsername(),
                'password' => $secrets->get('password'),
                'totp' => $secrets->get('totp'),
                'uris' => '' === $metadata->trimmedUrl() ? [] : [['match' => null, 'uri' => $metadata->trimmedUrl()]],
            ];
        } elseif (ItemType::Card === $type) {
            $used = [...$used, 'cardholder', 'number', 'expiry', 'cvc'];
            [$month, $year] = self::expiry($secrets->get('expiry'));
            $result['type'] = self::CARD;
            $result['card'] = [
                'cardholderName' => $secrets->get('cardholder'),
                'brand' => null,
                'number' => $secrets->get('number'),
                'expMonth' => $month,
                'expYear' => $year,
                'code' => $secrets->get('cvc'),
            ];
        } else {
            $result['type'] = self::NOTE;
            $result['secureNote'] = ['type' => 0];
            if ('' !== $metadata->trimmedUsername()) {
                $fields[] = ['name' => 'username', 'value' => $metadata->trimmedUsername(), 'type' => self::FIELD_TEXT, 'linkedId' => null];
            }
            if ('' !== $metadata->trimmedUrl()) {
                $fields[] = ['name' => 'url', 'value' => $metadata->trimmedUrl(), 'type' => self::FIELD_TEXT, 'linkedId' => null];
            }
        }
        foreach ($template->fields as $field) {
            $value = $secrets->get($field->name);
            if (\in_array($field->name, $used, true) || null === $value || '' === $value) {
                continue;
            }
            $hidden = \in_array($field->kind, [FieldKind::Secret, FieldKind::SecretMultiline], true);
            $fields[] = ['name' => $field->name, 'value' => $value, 'type' => $hidden ? self::FIELD_HIDDEN : self::FIELD_TEXT, 'linkedId' => null];
        }
        foreach (CustomFields::fromSecrets($secrets, $template)->fields as $custom) {
            $fields[] = ['name' => $custom->label, 'value' => $custom->value, 'type' => $custom->masked ? self::FIELD_HIDDEN : self::FIELD_TEXT, 'linkedId' => null];
        }
        if ([] !== $fields) {
            $result['fields'] = $fields;
        }
        $result['collectionIds'] = null;

        return $result;
    }

    /**
     * "MM/YY", "MM/YYYY" or "MM-YYYY" to month and four-digit year; null when unclear.
     *
     * @return array{string|null, string|null}
     */
    private static function expiry(?string $expiry): array
    {
        if (null === $expiry || 1 !== preg_match('/^\s*(0?[1-9]|1[0-2])\s*[\/.-]\s*(\d{2}|\d{4})\s*$/D', $expiry, $m)) {
            return [null, null];
        }

        return [(string) (int) $m[1], 2 === \strlen($m[2]) ? '20'.$m[2] : $m[2]];
    }

    /**
     * A stable UUID-shaped id per folder path and item, so the same export
     * twice gives the same ids.
     */
    private static function id(string $seed): string
    {
        $hex = substr(hash('sha256', 'keystead-export:'.$seed), 0, 32);

        return \sprintf('%s-%s-4%s-a%s-%s', substr($hex, 0, 8), substr($hex, 8, 4), substr($hex, 13, 3), substr($hex, 17, 3), substr($hex, 20, 12));
    }
}
