<?php

declare(strict_types=1);

namespace Keystead\Tests\Unit\Vault;

use Keystead\Vault\Health\PasswordStrength;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

#[CoversClass(PasswordStrength::class)]
final class PasswordStrengthTest extends TestCase
{
    public function testScores(): void
    {
        foreach ([
            '' => PasswordStrength::VERY_WEAK,
            'password' => PasswordStrength::VERY_WEAK,
            'aaaaaaaaaaaaaaaaaaaa' => PasswordStrength::VERY_WEAK,
            'abcdefghijklmnop' => PasswordStrength::VERY_WEAK,
            '1234567890123456' => PasswordStrength::VERY_WEAK,
            'Summer2024!' => PasswordStrength::WEAK,
            'Holidays' => PasswordStrength::VERY_WEAK,
            'Tr0ub4dor&3xq' => PasswordStrength::STRONG,
            'Kx9-mPq2' => PasswordStrength::FAIR,
            'q7#Lm2!vZp9@Rt4%Xw8&' => PasswordStrength::STRONG,
            'correct horse battery staple' => PasswordStrength::STRONG,
        ] as $password => $expected) {
            self::assertSame($expected, PasswordStrength::score((string) $password), (string) $password.' ('.round(PasswordStrength::bits((string) $password)).' bits)');
        }
    }
}
