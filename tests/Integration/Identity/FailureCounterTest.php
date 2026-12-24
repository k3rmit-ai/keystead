<?php

declare(strict_types=1);

namespace Keystead\Tests\Integration\Identity;

use Doctrine\DBAL\Connection;
use Doctrine\ORM\EntityManagerInterface;
use Keystead\Identity\Account\Account;
use Keystead\Identity\Account\TenantUser;
use Keystead\Identity\Security\TenantLoginAuthenticator;
use Keystead\Identity\Security\TwoStepLoginAuthenticator;
use Keystead\Tenancy\Context\TenantContext;
use Keystead\Tenancy\TenantDataEraser;
use Keystead\Tests\Support\AccountFixtures;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;
use Symfony\Component\Security\Core\Exception\AuthenticationException;

/**
 * A failed sign-in counts against the stored counter, not against the copy
 * the request loaded before the password check: parallel failures must each
 * be counted, or distributed guessing outruns the lockout (review 1.0, #1).
 */
#[CoversClass(TwoStepLoginAuthenticator::class)]
#[Group('database')]
final class FailureCounterTest extends KernelTestCase
{
    public function testAFailureCountsOnTopOfConcurrentFailures(): void
    {
        self::bootKernel();
        $container = self::getContainer();
        $fixtures = new AccountFixtures($container);
        $tenant = $fixtures->tenant('COUNTER');
        $user = $fixtures->user($tenant, 'target');
        $connection = $container->get(Connection::class);
        try {
            $container->get(TenantContext::class)->runAs($tenant->id(), static function () use ($container, $connection, $user): void {
                $em = $container->get(EntityManagerInterface::class);
                $em->clear();
                $stale = $em->find(TenantUser::class, $user->id());
                self::assertInstanceOf(TenantUser::class, $stale);
                // Meanwhile nine other requests failed and committed.
                $connection->executeStatement('UPDATE users SET failed_logins = ?, last_failed_login_at = ? WHERE id = ?', [Account::LOCK_THRESHOLD - 1, gmdate('Y-m-d H:i:s'), $user->id()]);

                $authenticator = $container->get(TenantLoginAuthenticator::class);
                $fail = new \ReflectionMethod(TwoStepLoginAuthenticator::class, 'fail');
                try {
                    $fail->invoke($authenticator, $stale, 'password');
                    self::fail('A failure must end the sign-in.');
                } catch (AuthenticationException) {
                }

                $row = $connection->fetchAssociative('SELECT failed_logins, locked_until FROM users WHERE id = ?', [$user->id()]);
                self::assertIsArray($row);
                self::assertEquals(Account::LOCK_THRESHOLD, $row['failed_logins'] ?? null);
                self::assertNotNull($row['locked_until'] ?? null, 'the tenth failure locks the account');
            });
        } finally {
            $connection->transactional(static fn () => $container->get(TenantDataEraser::class)->erase($tenant->id()));
            $fixtures->cleanUp();
        }
    }
}
