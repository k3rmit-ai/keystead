<?php

declare(strict_types=1);

namespace Keystead\Metrics;

/**
 * Prometheus text exposition format 0.0.4.
 */
final class PrometheusText
{
    public const string CONTENT_TYPE = 'text/plain; version=0.0.4; charset=utf-8';

    /**
     * @param list<Metric> $metrics
     */
    public static function render(array $metrics): string
    {
        $text = '';
        foreach ($metrics as $metric) {
            $text .= \sprintf("# HELP %s %s\n# TYPE %s gauge\n", $metric->name, self::escapeHelp($metric->help), $metric->name);
            foreach ($metric->samples as [$labels, $value]) {
                $text .= $metric->name.self::labels($labels).' '.self::value($value)."\n";
            }
        }

        return $text;
    }

    /**
     * @param array<string, string> $labels
     */
    private static function labels(array $labels): string
    {
        if ([] === $labels) {
            return '';
        }
        $parts = [];
        foreach ($labels as $name => $value) {
            $parts[] = $name.'="'.str_replace(['\\', '"', "\n"], ['\\\\', '\\"', '\\n'], $value).'"';
        }

        return '{'.implode(',', $parts).'}';
    }

    private static function value(int|float $value): string
    {
        return \is_int($value) ? (string) $value : rtrim(rtrim(\sprintf('%.6F', $value), '0'), '.');
    }

    private static function escapeHelp(string $help): string
    {
        return str_replace(['\\', "\n"], ['\\\\', '\\n'], $help);
    }
}
