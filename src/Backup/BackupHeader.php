<?php

declare(strict_types=1);

namespace Keystead\Backup;

/**
 * The unencrypted start of a tenant backup file. It names the tenant, the
 * schema and the root key, and carries the wrapped file key; it holds no
 * tenant data. The encrypted stream authenticates it (BackupFile).
 */
final readonly class BackupHeader
{
    public const int FORMAT = 1;

    public function __construct(
        public string $tenantId,
        public string $createdAt,
        public string $keysteadVersion,
        public string $schemaVersion,
        public string $database,
        public string $rootKeyId,
        public string $wrappedKey,
        public string $streamHeader,
    ) {
    }

    public function toJson(): string
    {
        return json_encode([
            'format' => self::FORMAT,
            'tenant_id' => $this->tenantId,
            'created_at' => $this->createdAt,
            'keystead_version' => $this->keysteadVersion,
            'schema_version' => $this->schemaVersion,
            'database' => $this->database,
            'root_key_id' => $this->rootKeyId,
            'wrapped_key' => $this->wrappedKey,
            'stream_header' => base64_encode($this->streamHeader),
        ], \JSON_THROW_ON_ERROR | \JSON_UNESCAPED_SLASHES);
    }

    public static function fromJson(string $json): self
    {
        try {
            $data = json_decode($json, true, 4, \JSON_THROW_ON_ERROR);
        } catch (\JsonException $e) {
            throw new BackupInvalid('The backup header is not valid JSON.', 0, $e);
        }
        if (!\is_array($data) || self::FORMAT !== ($data['format'] ?? null)) {
            throw new BackupInvalid('Unknown backup format.');
        }
        $string = static function (string $name) use ($data): string {
            $value = $data[$name] ?? null;
            if (!\is_string($value)) {
                throw new BackupInvalid(\sprintf('The backup header lacks %s.', $name));
            }

            return $value;
        };
        $streamHeader = base64_decode($string('stream_header'), true);
        if (false === $streamHeader || 1 !== preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/D', $string('tenant_id'))) {
            throw new BackupInvalid('The backup header is damaged.');
        }

        return new self(
            $string('tenant_id'),
            $string('created_at'),
            $string('keystead_version'),
            $string('schema_version'),
            $string('database'),
            $string('root_key_id'),
            $string('wrapped_key'),
            $streamHeader,
        );
    }
}
