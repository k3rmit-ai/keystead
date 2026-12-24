<?php

declare(strict_types=1);

namespace Keystead\Tests\Unit\Metrics;

use Keystead\Metrics\Metric;
use Keystead\Metrics\PrometheusText;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

#[CoversClass(PrometheusText::class)]
#[CoversClass(Metric::class)]
final class PrometheusTextTest extends TestCase
{
    public function testExpositionFormat(): void
    {
        $text = PrometheusText::render([
            new Metric('keystead_example', "Two\nlines \\ help.", [[['kind' => 'a"b\\c'], 3], [[], 0.25]]),
            Metric::single('keystead_plain', 'Plain.', 2.0),
        ]);

        self::assertSame(
            "# HELP keystead_example Two\\nlines \\\\ help.\n# TYPE keystead_example gauge\nkeystead_example{kind=\"a\\\"b\\\\c\"} 3\nkeystead_example 0.25\n"
            ."# HELP keystead_plain Plain.\n# TYPE keystead_plain gauge\nkeystead_plain 2\n",
            $text,
        );
    }

    public function testNamesAreChecked(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        Metric::single('other_metric', 'x', 1);
    }
}
