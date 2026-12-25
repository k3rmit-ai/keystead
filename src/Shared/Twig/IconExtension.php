<?php

declare(strict_types=1);

namespace Keystead\Shared\Twig;

use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Twig\Extension\AbstractExtension;
use Twig\TwigFunction;

/**
 * icon('name'): a Lucide icon from assets/icons/lucide, inline as SVG.
 *
 * Icons are decorative: aria-hidden and not focusable. Their meaning is always
 * in the text next to them (or in an accessible name of the control). Inline
 * SVG needs no request and nothing the Content Security Policy would block.
 */
final class IconExtension extends AbstractExtension
{
    /** @var array<string, string> inner SVG markup by icon name */
    private array $cache = [];

    public function __construct(
        #[Autowire('%kernel.project_dir%/assets/icons/lucide')]
        private readonly string $directory,
    ) {
    }

    public function getFunctions(): array
    {
        return [new TwigFunction('icon', $this->icon(...), ['is_safe' => ['html']])];
    }

    public function icon(string $name, string $class = ''): string
    {
        $classes = trim('icon '.preg_replace('/[^a-z0-9 _-]/', '', $class));

        return '<svg class="'.$classes.'" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" width="24" height="24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">'
            .($this->cache[$name] ??= $this->load($name))
            .'</svg>';
    }

    private function load(string $name): string
    {
        if (1 !== preg_match('/^[a-z0-9]+(-[a-z0-9]+)*$/', $name)) {
            throw new \InvalidArgumentException(\sprintf('Invalid icon name "%s".', $name));
        }
        $file = $this->directory.'/'.$name.'.svg';
        $svg = is_file($file) ? file_get_contents($file) : false;
        if (false === $svg || 1 !== preg_match('~<svg\b[^>]*>(.*)</svg>~s', $svg, $match)) {
            throw new \InvalidArgumentException(\sprintf('Unknown icon "%s".', $name));
        }

        return trim((string) preg_replace('/>\s+</', '><', $match[1]));
    }
}
