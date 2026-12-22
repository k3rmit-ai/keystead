<?php

declare(strict_types=1);

/*
 * Checks the evidence references in docs/security/**.md, so the ASVS
 * assessment and the threat model never point at something that does not
 * exist (any longer):
 *
 *  - `path/to/file` (repository-relative, in backticks) must exist;
 *  - `path/to/File.php::method` must name a method (or a test method) of
 *    that file;
 *  - "ADR 0012" (also "ADR 0012, 0019") must name an ADR file.
 *
 * Usage: php tools/ci/check-security-docs.php   (exit 1 on broken references)
 */

$root = dirname(__DIR__, 2);
$files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root.'/docs/security', FilesystemIterator::SKIP_DOTS));
$adrs = [];
$adrFiles = glob($root.'/docs/adr/[0-9][0-9][0-9][0-9]-*.md');
foreach (false === $adrFiles ? [] : $adrFiles as $adr) {
    $adrs[substr(basename($adr), 0, 4)] = true;
}

$problems = [];
$checked = 0;
foreach ($files as $file) {
    if (!$file instanceof SplFileInfo || 'md' !== $file->getExtension()) {
        continue;
    }
    $relative = substr($file->getPathname(), strlen($root) + 1);
    $lines = file($file->getPathname());
    if (false === $lines) {
        continue;
    }
    foreach ($lines as $number => $line) {
        $where = sprintf('%s:%d', str_replace('\\', '/', $relative), $number + 1);

        if (0 < (int) preg_match_all('/`((?:src|tests|config|templates|translations|migrations|deploy|tools|docs|assets|\.github)\/[^`\s*]+?)(?:::([A-Za-z_][A-Za-z0-9_]*)(?:\(\))?)?`/', $line, $matches, \PREG_SET_ORDER)) {
            foreach ($matches as $match) {
                ++$checked;
                $path = rtrim($match[1], '/');
                if (!file_exists($root.'/'.$path)) {
                    $problems[] = sprintf('%s: `%s` does not exist', $where, $path);
                    continue;
                }
                if (isset($match[2])) {
                    $source = is_file($root.'/'.$path) ? (string) file_get_contents($root.'/'.$path) : '';
                    // PHP: a method of that name; other files: the name appears.
                    $pattern = str_ends_with($path, '.php') ? '/function\s+'.preg_quote($match[2], '/').'\s*\(/' : '/\b'.preg_quote($match[2], '/').'\b/';
                    if (1 !== preg_match($pattern, $source)) {
                        $problems[] = sprintf('%s: `%s` has no `%s`', $where, $path, $match[2]);
                    }
                }
            }
        }

        if (0 < (int) preg_match_all('/\bADRs? ((?:\d{4})(?:(?:, | and | or |\/)\d{4})*)/', $line, $matches)) {
            foreach ($matches[1] as $list) {
                $ids = preg_split('/, | and | or |\//', $list);
                foreach (false === $ids ? [] : $ids as $id) {
                    ++$checked;
                    if (!isset($adrs[$id])) {
                        $problems[] = sprintf('%s: ADR %s does not exist', $where, $id);
                    }
                }
            }
        }
    }
}

if ([] !== $problems) {
    fwrite(\STDERR, implode("\n", $problems)."\n");
    fwrite(\STDERR, sprintf("%d broken of %d references.\n", count($problems), $checked));
    exit(1);
}
echo sprintf("All %d references in docs/security exist.\n", $checked);
