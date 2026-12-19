<?php

declare(strict_types=1);

namespace Keystead\Tests\Integration\Identity;

use Doctrine\DBAL\Connection;
use Keystead\Identity\Account\PlatformAdmin;
use Keystead\Identity\Account\SecondFactorClaims;
use Keystead\Identity\Totp\RecoveryCodes;
use Keystead\Tests\Support\AccountFixtures;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;

/**
 * Two requests that loaded the same account race to use the same code:
 * only the first claim succeeds, even though the second still holds the
 * old state in memory.
 */
#[CoversClass(SecondFactorClaims::class)]
#[Group('database')]
final class SecondFactorClaimsTest extends KernelTestCase
{
    private AccountFixtures $fixtures;

    protected function setUp(): void
    {
        self::bootKernel();
        $this->fixtures = new AccountFixtures(self::getContainer());
    }

    protected function tearDown(): void
    {
        $this->fixtures->cleanUp();
        parent::tearDown();
    }

    public function testATotpStepIsClaimedOnlyOnce(): void
    {
        $admin = $this->fixtures->admin();
        $this->fixtures->enableTotp($admin);
        $claims = self::getContainer()->get(SecondFactorClaims::class);
        [$first, $second] = [$this->load($admin), $this->load($admin)];

        self::assertTrue($claims->claimTotpStep($first, 1000));
        self::assertFalse($claims->claimTotpStep($second, 1000), 'concurrent use of the same step');
        self::assertFalse($claims->claimTotpStep($this->load($admin), 999));
        self::assertTrue($claims->claimTotpStep($this->load($admin), 1001));
    }

    public function testARecoveryCodeIsClaimedOnlyOnce(): void
    {
        $admin = $this->fixtures->admin();
        [, $codes] = $this->fixtures->enableTotp($admin);
        $claims = self::getContainer()->get(SecondFactorClaims::class);
        [$first, $second] = [$this->load($admin), $this->load($admin)];
        $code = $codes[0] ?? self::fail('no code');

        self::assertTrue($claims->claimRecoveryCode($first, RecoveryCodes::hash($admin->id(), $code)));
        self::assertFalse($claims->claimRecoveryCode($second, RecoveryCodes::hash($admin->id(), $code)), 'concurrent use of the same code');
        self::assertSame(9, $this->load($admin)->remainingRecoveryCodes());
    }

    private function load(PlatformAdmin $admin): PlatformAdmin
    {
        // A separate object each time, as two requests would have.
        $row = self::getContainer()->get(Connection::class)->fetchAssociative('SELECT * FROM platform_admins WHERE id = ?', [$admin->id()]);
        self::assertIsArray($row);
        $copy = new \ReflectionClass(PlatformAdmin::class)->newInstanceWithoutConstructor();
        foreach (['id' => 'id', 'totpLastStep' => 'totp_last_step', 'recoveryCodes' => 'recovery_codes', 'totpSecret' => 'totp_secret'] as $property => $column) {
            new \ReflectionProperty(PlatformAdmin::class, $property)->setValue($copy, $row[$column] ?? null);
        }

        return $copy;
    }
}
