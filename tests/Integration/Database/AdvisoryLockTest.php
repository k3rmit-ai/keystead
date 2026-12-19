<?php

declare(strict_types=1);

namespace Keystead\Tests\Integration\Database;

use Keystead\Shared\Database\AdvisoryLock;
use Keystead\Tests\Support\ScratchDatabase;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\TestCase;

#[CoversClass(AdvisoryLock::class)]
#[Group('database')]
final class AdvisoryLockTest extends TestCase
{
    public function testOnlyOneSessionHoldsTheLock(): void
    {
        $first = ScratchDatabase::connect();
        $second = ScratchDatabase::connect();
        $a = new AdvisoryLock($first, 'keystead.test-lock');
        $b = new AdvisoryLock($second, 'keystead.test-lock');

        self::assertTrue($a->acquire(1));
        self::assertTrue($a->acquire(1), 'acquiring a held lock again is a no-op');
        self::assertFalse($b->acquire(0));
        self::assertFalse($b->isHeld());

        $a->release();
        self::assertFalse($a->isHeld());
        self::assertTrue($b->acquire(1));
        $b->release();
        $b->release();

        $first->close();
        $second->close();
    }

    public function testClosingTheConnectionReleasesTheLock(): void
    {
        $first = ScratchDatabase::connect();
        $second = ScratchDatabase::connect();
        self::assertTrue(new AdvisoryLock($first, 'keystead.test-crash')->acquire(1));

        $first->close();

        $lock = new AdvisoryLock($second, 'keystead.test-crash');
        self::assertTrue($lock->acquire(2));
        $lock->release();
        $second->close();
    }

    public function testRejectsInvalidNames(): void
    {
        $this->expectException(\InvalidArgumentException::class);

        new AdvisoryLock(ScratchDatabase::connect(), "bad name';--");
    }
}
