<?php

declare(strict_types=1);

namespace Keystead\Import;

use Keystead\Crypto\Aead;
use Keystead\Crypto\AssociatedData;
use Keystead\Crypto\DecryptionFailed;
use Keystead\Crypto\SymmetricKey;
use Keystead\Identity\Account\TenantUser;
use Keystead\Vault\Domain\Folder;
use Psr\Cache\CacheItemPoolInterface;
use Symfony\Component\Cache\PruneableInterface;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\HttpFoundation\RequestStack;

/**
 * Keeps a previewed import until the user confirms it (ADR 0027).
 *
 * The parsed entries are encrypted with a fresh key that the server does
 * not keep: the ciphertext goes into a cache pool on tmpfs
 * (KEYSTEAD_IMPORT_STAGING_DIR), the key into the
 * preview page's confirmation form (as part of the ticket). Neither the
 * cache nor the session alone reveals a secret. The ciphertext is bound to
 * tenant, user, target folder and staging id; the session remembers the
 * one staging id it may confirm. A ticket works once and expires after
 * LIFETIME seconds.
 */
final readonly class Staging
{
    public const int LIFETIME = 900;
    private const string SESSION_KEY = '_keystead_import';
    private const string PURPOSE = 'import-staging';

    public function __construct(
        #[Autowire(service: 'keystead.import_staging')]
        private CacheItemPoolInterface $pool,
        private RequestStack $requests,
    ) {
    }

    /**
     * @return string the ticket for the confirmation form
     */
    public function stage(StagedImport $import, TenantUser $user, Folder $target): string
    {
        $this->discard();
        // Abandoned previews: their ciphertext is useless without the key,
        // but it should not linger either.
        if ($this->pool instanceof PruneableInterface) {
            $this->pool->prune();
        }
        $id = bin2hex(random_bytes(16));
        $key = SymmetricKey::generate();
        $json = $import->toJson();
        $ciphertext = Aead::encrypt($key, 0, $json, self::context($id, $user, $target));
        sodium_memzero($json);

        $item = $this->pool->getItem(self::cacheKey($id));
        $item->set($ciphertext);
        $item->expiresAfter(self::LIFETIME);
        $this->pool->save($item);
        $this->requests->getSession()->set(self::SESSION_KEY, $id);

        return $id.'.'.sodium_bin2base64($key->bytes(), \SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING);
    }

    /**
     * The staged import for $ticket, removed on the way (single use); null
     * when unknown, expired, of another session, user or folder, or
     * tampered with.
     */
    public function take(#[\SensitiveParameter] string $ticket, TenantUser $user, Folder $target): ?StagedImport
    {
        $session = $this->requests->getSession();
        $expected = $session->get(self::SESSION_KEY);
        $parts = explode('.', $ticket, 2);
        if (!\is_string($expected) || 2 !== \count($parts) || 1 !== preg_match('/^[0-9a-f]{32}$/D', $parts[0]) || !hash_equals($expected, $parts[0])) {
            return null;
        }
        [$id, $encodedKey] = $parts;
        $item = $this->pool->getItem(self::cacheKey($id));
        $ciphertext = $item->isHit() ? $item->get() : null;
        $this->discard();
        if (!\is_string($ciphertext)) {
            return null;
        }
        try {
            $bytes = sodium_base642bin($encodedKey, \SODIUM_BASE64_VARIANT_URLSAFE_NO_PADDING);
            $json = Aead::decrypt(new SymmetricKey($bytes), $ciphertext, self::context($id, $user, $target));
            sodium_memzero($bytes);
        } catch (\SodiumException|\InvalidArgumentException|DecryptionFailed) {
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
     * Forgets the session's staged import, if any.
     */
    public function discard(): void
    {
        $session = $this->requests->getSession();
        $id = $session->get(self::SESSION_KEY);
        if (\is_string($id) && 1 === preg_match('/^[0-9a-f]{32}$/D', $id)) {
            $this->pool->deleteItem(self::cacheKey($id));
        }
        $session->remove(self::SESSION_KEY);
    }

    private static function cacheKey(string $id): string
    {
        return 'import_'.$id;
    }

    private static function context(string $id, TenantUser $user, Folder $target): AssociatedData
    {
        return AssociatedData::of(self::PURPOSE, [
            'tenant' => $user->tenantId()->value,
            'user' => $user->id(),
            'folder' => $target->id(),
            'staging' => $id,
        ]);
    }
}
