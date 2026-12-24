<?php

declare(strict_types=1);

namespace Keystead\Import;

use Doctrine\DBAL\Connection;
use Keystead\Crypto\Aead;
use Keystead\Crypto\AssociatedData;
use Keystead\Crypto\DecryptionFailed;
use Keystead\Crypto\SymmetricKey;
use Keystead\Identity\Account\TenantUser;
use Keystead\Import\Source\UnreadableFile;
use Keystead\Vault\Domain\Folder;
use Psr\Clock\ClockInterface;
use Symfony\Component\HttpFoundation\RequestStack;
use Symfony\Component\Messenger\MessageBusInterface;

/**
 * An import from upload to confirmation (ADR 0027, ADR 0045).
 *
 * The upload is encrypted with a fresh key and stored as an import job
 * (import_jobs); the worker parses it in its own process (ParseImport) and
 * replaces it with the parsed entries, encrypted with the same key. The key
 * travels only in the worker's message (removed once handled) and in the
 * page's ticket, so afterwards the server alone cannot read the job.
 * Everything is bound to tenant, user, target folder and job id; the
 * session remembers the one job it may confirm. A ticket works once and
 * expires after LIFETIME seconds.
 */
final readonly class Staging
{
    public const int LIFETIME = 900;
    public const string PENDING = 'pending';
    public const string PARSING = 'parsing';
    public const string READY = 'ready';
    public const string FAILED = 'failed';
    private const string SESSION_KEY = '_keystead_import';
    private const string PURPOSE = 'import-staging';

    public function __construct(
        private Connection $connection,
        private RequestStack $requests,
        private ClockInterface $clock,
        private MessageBusInterface $bus,
    ) {
    }

    /**
     * Stores the upload and asks the worker to parse it.
     *
     * @return string the ticket (job id and key) for the preview page
     */
    public function queue(ImportFormat $format, bool $keepFolders, #[\SensitiveParameter] string $content, TenantUser $user, Folder $target): string
    {
        $this->discard();
        $this->purgeExpired();
        $id = bin2hex(random_bytes(16));
        $key = SymmetricKey::generate();
        $json = json_encode(['format' => $format->value, 'keep_folders' => $keepFolders, 'content' => $content], \JSON_THROW_ON_ERROR | \JSON_UNESCAPED_UNICODE | \JSON_UNESCAPED_SLASHES | \JSON_INVALID_UTF8_SUBSTITUTE);
        $payload = Aead::encrypt($key, 0, $json, self::context($id, $user->tenantId()->value, $user->id(), $target->id()));
        sodium_memzero($json);
        $this->connection->insert('import_jobs', [
            'id' => $id,
            'tenant_id' => $user->tenantId()->value,
            'user_id' => $user->id(),
            'folder_id' => $target->id(),
            'format' => $format->value,
            'state' => self::PENDING,
            'reason' => null,
            'payload' => $payload,
            'created_at' => $this->now(),
        ]);
        $encodedKey = sodium_bin2base64($key->bytes(), \SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING);
        $this->bus->dispatch(new ParseImport($id, $encodedKey));
        $this->requests->getSession()->set(self::SESSION_KEY, $id);

        return $id.'.'.$encodedKey;
    }

    /**
     * The state of the session's job: [PENDING|PARSING|READY|FAILED, reason,
     * seconds since the upload, format], or null when the ticket is not
     * valid here.
     *
     * @return array{string, string|null, int, ImportFormat|null}|null
     */
    public function status(#[\SensitiveParameter] string $ticket, TenantUser $user, Folder $target): ?array
    {
        $row = $this->row($ticket, $user, $target);
        if (null === $row) {
            return null;
        }
        $age = $this->clock->now()->getTimestamp() - new \DateTimeImmutable($row['created_at'], new \DateTimeZone('UTC'))->getTimestamp();

        return [$row['state'], $row['reason'], max(0, $age), ImportFormat::tryFrom($row['format'])];
    }

    /**
     * The parsed import for $ticket without removing it, for the preview.
     */
    public function peek(#[\SensitiveParameter] string $ticket, TenantUser $user, Folder $target): ?StagedImport
    {
        return $this->staged($ticket, $user, $target, false);
    }

    /**
     * The parsed import for $ticket, removed on the way (single use); null
     * when not ready, unknown, expired, of another session, user or folder,
     * or tampered with.
     */
    public function take(#[\SensitiveParameter] string $ticket, TenantUser $user, Folder $target): ?StagedImport
    {
        return $this->staged($ticket, $user, $target, true);
    }

    private function staged(string $ticket, TenantUser $user, Folder $target, bool $remove): ?StagedImport
    {
        $row = $this->row($ticket, $user, $target);
        if (null === $row || self::READY !== $row['state']) {
            return null;
        }
        if ($remove) {
            $this->discard();
        }
        $parts = explode('.', $ticket, 2);
        $id = $parts[0];
        $encodedKey = $parts[1] ?? '';
        $json = self::open($row['payload'], $encodedKey, self::context($id, $user->tenantId()->value, $user->id(), $target->id()));
        if (null === $json) {
            return null;
        }
        try {
            return StagedImport::fromJson($json);
        } catch (\UnexpectedValueException) {
            return null;
        } finally {
            sodium_memzero($json);
        }
    }

    /**
     * Forgets the session's job, if any.
     */
    public function discard(): void
    {
        $session = $this->requests->getSession();
        $id = $session->get(self::SESSION_KEY);
        if (\is_string($id) && 1 === preg_match('/^[0-9a-f]{32}$/D', $id)) {
            $this->connection->delete('import_jobs', ['id' => $id]);
        }
        $session->remove(self::SESSION_KEY);
    }

    /**
     * Worker side (ParseImportHandler): parses a pending job. A job found
     * in PARSING was being parsed when a worker died (for example out of
     * memory): it fails instead of crashing the next worker too.
     */
    public function parse(string $id, #[\SensitiveParameter] string $encodedKey): void
    {
        $row = $this->connection->fetchAssociative('SELECT * FROM import_jobs WHERE id = ?', [$id]);
        if (false === $row || !\is_string($row['state'] ?? null) || !\is_string($row['payload'] ?? null)) {
            return;
        }
        $created = $row['created_at'] ?? null;
        if (!\is_string($created) || $this->clock->now()->getTimestamp() - new \DateTimeImmutable($created, new \DateTimeZone('UTC'))->getTimestamp() > self::LIFETIME) {
            // A message that waited longer than the job lives (worker stopped,
            // retried from the failure transport): the job goes, nothing is decrypted.
            $this->connection->delete('import_jobs', ['id' => $id]);

            return;
        }
        if (self::PARSING === $row['state']) {
            $this->fail($id, 'crashed');

            return;
        }
        $tenantId = $row['tenant_id'] ?? null;
        $userId = $row['user_id'] ?? null;
        $folderId = $row['folder_id'] ?? null;
        if (self::PENDING !== $row['state'] || !\is_string($tenantId) || !\is_string($userId) || !\is_string($folderId)) {
            return;
        }
        $this->connection->update('import_jobs', ['state' => self::PARSING], ['id' => $id]);
        $context = self::context($id, $tenantId, $userId, $folderId);
        $json = self::open($row['payload'], $encodedKey, $context);
        $upload = null === $json ? null : json_decode($json, true, 4);
        if (null !== $json) {
            sodium_memzero($json);
        }
        $format = \is_array($upload) && \is_string($upload['format'] ?? null) ? ImportFormat::tryFrom($upload['format']) : null;
        if (!\is_array($upload) || null === $format || !\is_bool($upload['keep_folders'] ?? null) || !\is_string($upload['content'] ?? null)) {
            $this->fail($id, 'damaged');

            return;
        }
        try {
            $parsed = $format->read($upload['content']);
        } catch (UnreadableFile $e) {
            $this->fail($id, $e->reason);

            return;
        }
        $staged = new StagedImport($format, $upload['keep_folders'], $parsed)->toJson();
        $bytes = sodium_base642bin($encodedKey, \SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING);
        $payload = Aead::encrypt(new SymmetricKey($bytes), 0, $staged, $context);
        sodium_memzero($bytes);
        sodium_memzero($staged);
        $this->connection->update('import_jobs', ['state' => self::READY, 'payload' => $payload], ['id' => $id]);
    }

    public function fail(string $id, string $reason): void
    {
        $this->connection->update('import_jobs', ['state' => self::FAILED, 'reason' => substr($reason, 0, 32), 'payload' => ''], ['id' => $id]);
    }

    /**
     * Removes jobs older than LIFETIME (abandoned previews).
     */
    public function purgeExpired(): int
    {
        $cutoff = $this->clock->now()->setTimezone(new \DateTimeZone('UTC'))->modify(\sprintf('-%d seconds', self::LIFETIME))->format('Y-m-d H:i:s');

        return (int) $this->connection->executeStatement('DELETE FROM import_jobs WHERE created_at < ?', [$cutoff]);
    }

    /**
     * @return array{state: string, reason: string|null, payload: string, created_at: string, format: string}|null
     */
    private function row(string $ticket, TenantUser $user, Folder $target): ?array
    {
        $expected = $this->requests->getSession()->get(self::SESSION_KEY);
        $parts = explode('.', $ticket, 2);
        if (!\is_string($expected) || 2 !== \count($parts) || 1 !== preg_match('/^[0-9a-f]{32}$/D', $parts[0]) || !hash_equals($expected, $parts[0])) {
            return null;
        }
        $row = $this->connection->fetchAssociative(
            'SELECT state, reason, format, payload, created_at FROM import_jobs WHERE id = ? AND tenant_id = ? AND user_id = ? AND folder_id = ?',
            [$parts[0], $user->tenantId()->value, $user->id(), $target->id()],
        );
        $state = false === $row ? null : ($row['state'] ?? null);
        $payload = false === $row ? null : ($row['payload'] ?? null);
        $created = false === $row ? null : ($row['created_at'] ?? null);
        if (false === $row || !\is_string($state) || !\is_string($payload) || !\is_string($created)) {
            return null;
        }
        if ($this->clock->now()->getTimestamp() - new \DateTimeImmutable($created, new \DateTimeZone('UTC'))->getTimestamp() > self::LIFETIME) {
            return null;
        }

        return [
            'state' => $state,
            'reason' => \is_string($row['reason'] ?? null) ? $row['reason'] : null,
            'payload' => $payload,
            'created_at' => $created,
            'format' => \is_string($row['format'] ?? null) ? $row['format'] : '',
        ];
    }

    private static function open(string $payload, #[\SensitiveParameter] string $encodedKey, AssociatedData $context): ?string
    {
        try {
            $bytes = sodium_base642bin($encodedKey, \SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING);
            $json = Aead::decrypt(new SymmetricKey($bytes), $payload, $context);
            sodium_memzero($bytes);

            return $json;
        } catch (\SodiumException|\InvalidArgumentException|DecryptionFailed) {
            return null;
        }
    }

    private function now(): string
    {
        return $this->clock->now()->setTimezone(new \DateTimeZone('UTC'))->format('Y-m-d H:i:s');
    }

    private static function context(string $id, string $tenantId, string $userId, string $folderId): AssociatedData
    {
        return AssociatedData::of(self::PURPOSE, [
            'tenant' => $tenantId,
            'user' => $userId,
            'folder' => $folderId,
            'staging' => $id,
        ]);
    }
}
