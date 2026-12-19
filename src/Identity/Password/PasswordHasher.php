<?php

declare(strict_types=1);

namespace Keystead\Identity\Password;

use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\PasswordHasher\Hasher\NativePasswordHasher;
use Symfony\Contracts\Cache\CacheInterface;

/**
 * Argon2id password hashing (PHP's password_hash). Default 19 MiB and three
 * iterations, above the OWASP baseline; configurable.
 *
 * verifyDummy() costs the same as a real verification, so a sign-in for an
 * unknown tenant or user takes as long as one with a wrong password. The
 * dummy hash is made once per parameter set and kept in the shared cache:
 * computing it per request would itself double the time and give the
 * difference away.
 */
final class PasswordHasher
{
    private NativePasswordHasher $hasher;
    private string $parameters;

    public function __construct(
        #[Autowire(service: 'cache.app')]
        private readonly CacheInterface $cache,
        #[Autowire('%keystead.password.memory_kib%')]
        int $memoryKib = 19456,
        #[Autowire('%keystead.password.iterations%')]
        int $iterations = 3,
    ) {
        $this->hasher = new NativePasswordHasher($iterations, $memoryKib * 1024, null, \PASSWORD_ARGON2ID);
        $this->parameters = $memoryKib.'-'.$iterations;
    }

    public function hash(#[\SensitiveParameter] string $password): string
    {
        return $this->hasher->hash($password);
    }

    public function verify(string $hash, #[\SensitiveParameter] string $password): bool
    {
        return $this->hasher->verify($hash, $password);
    }

    public function needsRehash(string $hash): bool
    {
        return $this->hasher->needsRehash($hash);
    }

    public function verifyDummy(#[\SensitiveParameter] string $password): void
    {
        $this->hasher->verify($this->dummyHash(), $password);
    }

    public function dummyHash(): string
    {
        return $this->cache->get('keystead_password_dummy_'.$this->parameters, fn (): string => $this->hasher->hash(bin2hex(random_bytes(16))));
    }
}
