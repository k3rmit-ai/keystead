<?php

declare(strict_types=1);

namespace Keystead\Tests\Support;

use Doctrine\ORM\EntityManagerInterface;
use Keystead\Identity\Account\Account;
use Keystead\Identity\Account\AccountSecrets;
use Keystead\Identity\Account\PlatformAdmin;
use Keystead\Identity\Account\TenantRole;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Password\PasswordHasher;
use Keystead\Identity\Totp\RecoveryCodes;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\Domain\AdminVisibility;
use Keystead\Tenancy\Domain\Tenant;
use Keystead\Tenancy\Domain\TenantPrefix;
use Keystead\Tenancy\TenantProvisioner;
use OTPHP\TOTP;
use Psr\Container\ContainerInterface;
use Symfony\Component\Clock\NativeClock;

/**
 * Creates tenants and accounts for sign-in tests, and cleans up after them.
 */
final class AccountFixtures
{
    public const string PASSWORD = 'correct horse battery staple';

    /** @var list<string> */
    private array $tenantIds = [];

    /** @var list<string> */
    private array $adminIds = [];

    public function __construct(private readonly ContainerInterface $container)
    {
    }

    public function tenant(string $prefix = 'LOGIN'): Tenant
    {
        $tenant = $this->get(TenantProvisioner::class)->create(TenantPrefix::fromString(substr($prefix.strtoupper(bin2hex(random_bytes(3))), 0, 15)), 'Login test', AdminVisibility::Deny);
        $this->tenantIds[] = $tenant->id()->value;

        return $tenant;
    }

    public function user(Tenant $tenant, string $username = 'jdoe', TenantRole $role = TenantRole::User): TenantUser
    {
        return $this->get(TenantContext::class)->runAs($tenant->id(), function () use ($tenant, $username, $role): TenantUser {
            $user = new TenantUser($tenant->id(), $username, 'John Doe', $this->get(PasswordHasher::class)->hash(self::PASSWORD), $role, new \DateTimeImmutable());
            $em = $this->get(EntityManagerInterface::class);
            $em->persist($user);
            $em->flush();

            return $user;
        });
    }

    public function admin(string $username = 'root-admin'): PlatformAdmin
    {
        $admin = new PlatformAdmin($username.bin2hex(random_bytes(3)), 'Platform Admin', $this->get(PasswordHasher::class)->hash(self::PASSWORD), new \DateTimeImmutable());
        $em = $this->get(EntityManagerInterface::class);
        $em->persist($admin);
        $em->flush();
        $this->adminIds[] = $admin->id();

        return $admin;
    }

    /**
     * Turns on TOTP with a known secret; returns [secret, recovery codes].
     *
     * @return array{string, list<string>}
     */
    public function enableTotp(Account $account, ?Tenant $tenant = null): array
    {
        $secret = TOTP::generate(new NativeClock(), 20)->getSecret();
        $codes = RecoveryCodes::generate();
        $hashes = array_map(static fn (string $c): string => RecoveryCodes::hash($account->id(), $c), $codes);
        $enable = function () use ($account, $secret, $hashes): void {
            $em = $this->get(EntityManagerInterface::class);
            $managed = $em->find($account::class, $account->id());
            \assert($managed instanceof Account);
            $this->get(AccountSecrets::class)->enableSecondFactor($managed, $secret, 0, $hashes);
            $em->flush();
        };
        null === $tenant ? $enable() : $this->get(TenantContext::class)->runAs($tenant->id(), $enable);

        return [$secret, $codes];
    }

    /** @var array<string, list<int>> time steps already handed out per secret */
    private static array $issued = [];

    /**
     * A code for the step $offsetSteps away from now. Each step is accepted
     * once: when the clock crossed a 30-second boundary since an earlier
     * call, the asked step may already have been handed out, so the next
     * free step in the accepted window (now - 1 .. now + 1) is used instead.
     * To test a replay, keep the returned code and send it again.
     */
    public static function code(string $secret, int $offsetSteps = 0): string
    {
        \assert('' !== $secret);
        $now = intdiv(time(), 30);
        $issued = self::$issued[$secret] ?? [];
        $step = $now + $offsetSteps;
        if (\in_array($step, $issued, true)) {
            foreach ([$now + 1, $now, $now - 1] as $candidate) {
                if (!\in_array($candidate, $issued, true)) {
                    $step = $candidate;
                    break;
                }
            }
        }
        self::$issued[$secret][] = $step;

        return TOTP::createFromSecret($secret, new NativeClock())->at(max(0, 30 * $step));
    }

    public function cleanUp(): void
    {
        $connection = $this->get(EntityManagerInterface::class)->getConnection();
        foreach ($this->tenantIds as $id) {
            $connection->delete('tenants', ['id' => $id]);
        }
        foreach ($this->adminIds as $id) {
            $connection->delete('platform_admins', ['id' => $id]);
        }
    }

    /**
     * @template T of object
     *
     * @param class-string<T> $id
     *
     * @return T
     */
    private function get(string $id): object
    {
        $service = $this->container->get($id);
        \assert($service instanceof $id);

        return $service;
    }
}
