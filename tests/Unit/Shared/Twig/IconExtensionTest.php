<?php

declare(strict_types=1);

namespace Keystead\Tests\Unit\Shared\Twig;

use Keystead\Shared\Twig\IconExtension;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

#[CoversClass(IconExtension::class)]
final class IconExtensionTest extends TestCase
{
    private IconExtension $icons;

    protected function setUp(): void
    {
        $this->icons = new IconExtension(\dirname(__DIR__, 4).'/assets/icons/lucide');
    }

    public function testIconsAreInlineDecorativeSvg(): void
    {
        $svg = $this->icons->icon('copy', 'small" onload="x');

        self::assertStringStartsWith('<svg class="icon small onloadx" ', $svg);
        self::assertStringContainsString('aria-hidden="true" focusable="false"', $svg);
        self::assertStringContainsString('<rect width="14" height="14" x="8" y="8" rx="2" ry="2" /><path ', $svg);
        self::assertStringEndsWith('</svg>', $svg);
        self::assertStringNotContainsString('@license', $svg);
    }

    public function testUnknownOrInvalidNamesAreRefused(): void
    {
        foreach (['no-such-icon', '../LICENSE', 'Copy', ''] as $name) {
            try {
                $this->icons->icon($name);
                self::fail($name);
            } catch (\InvalidArgumentException) {
                self::addToAssertionCount(1);
            }
        }
    }
}
