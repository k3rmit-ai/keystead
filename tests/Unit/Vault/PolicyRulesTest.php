<?php

declare(strict_types=1);

namespace Keystead\Tests\Unit\Vault;

use Keystead\Vault\Domain\PolicyMode;
use Keystead\Vault\Domain\PolicyRules;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

#[CoversClass(PolicyRules::class)]
final class PolicyRulesTest extends TestCase
{
    public function testProblemsNameTheLengthAndEveryMissingClass(): void
    {
        $rules = new PolicyRules(12, true, true, true, true, null, PolicyMode::Block);
        self::assertSame([], $rules->problems('Correct-Horse-7-Battery'));
        self::assertSame(['length', 'upper', 'digit', 'symbol'], $rules->problems('short'));
        self::assertSame(['lower'], $rules->problems('ÄÖÜ-ÉÈ-1234567'), 'Unicode capitals count as capitals');
        self::assertSame([], $rules->problems('ßtraße-Ölwerk-١٢'), 'Unicode lower case and digits count');
        self::assertSame(['symbol'], $rules->problems('Twelve chars 1a'), 'a space is no symbol');
        self::assertSame(['length'], new PolicyRules(10, false, false, false, false, 90, PolicyMode::Warn)->problems('äöüäöüäöü'), 'length in characters, not bytes');
    }

    public function testLimits(): void
    {
        foreach ([[7, null], [129, null], [12, 0], [12, 3651]] as [$length, $age]) {
            try {
                new PolicyRules($length, true, false, false, false, $age, PolicyMode::Warn);
                self::fail(\sprintf('accepted length %d, age %s', $length, var_export($age, true)));
            } catch (\InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
        self::assertSame(['min_length' => 8, 'lower' => false, 'upper' => false, 'digit' => false, 'symbol' => true, 'max_age_days' => 3650, 'mode' => 'warn'], new PolicyRules(8, false, false, false, true, 3650, PolicyMode::Warn)->toArray());
    }
}
