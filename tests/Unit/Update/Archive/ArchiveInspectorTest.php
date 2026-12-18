<?php

declare(strict_types=1);

namespace Keystead\Tests\Unit\Update\Archive;

use Keystead\Tests\Support\TarBuilder;
use Keystead\Update\Archive\ArchiveInspector;
use Keystead\Update\Archive\ArchiveLimits;
use Keystead\Update\Archive\ArchivePathPolicy;
use Keystead\Update\Archive\ArchiveSummary;
use Keystead\Update\Archive\TarEntry;
use Keystead\Update\Archive\TarEntryType;
use Keystead\Update\Archive\TarGzReader;
use Keystead\Update\Archive\UnsafeArchive;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

#[CoversClass(ArchiveInspector::class)]
#[CoversClass(ArchiveLimits::class)]
#[CoversClass(ArchivePathPolicy::class)]
#[CoversClass(ArchiveSummary::class)]
#[CoversClass(TarEntry::class)]
#[CoversClass(TarEntryType::class)]
#[CoversClass(TarGzReader::class)]
#[CoversClass(UnsafeArchive::class)]
final class ArchiveInspectorTest extends TestCase
{
    private const string ROOT = 'keystead-1.0.0';

    /** @var list<string> */
    private array $files = [];

    protected function tearDown(): void
    {
        foreach ($this->files as $file) {
            if (is_file($file)) {
                unlink($file);
            }
        }
    }

    public function testAcceptsAWellFormedPackage(): void
    {
        $path = $this->write(self::valid());

        $summary = $this->inspector()->inspect($path, self::ROOT);

        self::assertSame(2, $summary->files);
        self::assertSame(3, $summary->directories);
        self::assertSame(\strlen('<?php // console') + \strlen('hello'), $summary->totalBytes);
    }

    public function testHonoursPaxPathForLongNames(): void
    {
        $long = self::ROOT.'/'.str_repeat('d/', 70).'file.txt';
        $path = $this->write(new TarBuilder()->directory(self::ROOT)->pax(['path' => $long])->file('ignored', 'x'));

        self::assertSame(1, $this->inspector()->inspect($path, self::ROOT)->files);
    }

    public function testHonoursGnuLongName(): void
    {
        $long = self::ROOT.'/'.str_repeat('e', 150).'.txt';
        $path = $this->write(new TarBuilder()->directory(self::ROOT)->gnuLongName($long)->file('ignored', 'x'));

        self::assertSame(1, $this->inspector()->inspect($path, self::ROOT)->files);
    }

    public function testSkipsGlobalPaxHeaders(): void
    {
        $path = $this->write(new TarBuilder()->entry('pax_global_header', 'g', "15 comment=abc\n", 0o644)->directory(self::ROOT)->file(self::ROOT.'/a', 'x'));

        self::assertSame(1, $this->inspector()->inspect($path, self::ROOT)->files);
    }

    public function testReaderExposesEntriesAndContents(): void
    {
        $path = $this->write(self::valid());
        $seen = [];

        new TarGzReader()->walk($path, static function (TarEntry $entry, \Closure $read) use (&$seen): void {
            $content = '';
            while (false !== ($chunk = $read(3))) {
                $content .= $chunk;
            }
            $seen[] = [$entry->path, $entry->type, $entry->mode, $content];
        });

        self::assertCount(5, $seen);
        self::assertSame([self::ROOT.'/bin/console', TarEntryType::File, 0o755, '<?php // console'], $seen[2]);
        self::assertSame([self::ROOT.'/', TarEntryType::Directory, 0o755, ''], $seen[0]);
    }

    /**
     * @return iterable<string, array{TarBuilder, string}>
     */
    public static function unsafeArchives(): iterable
    {
        $base = static fn (): TarBuilder => new TarBuilder()->directory(self::ROOT);

        yield 'symlink' => [$base()->symlink(self::ROOT.'/link', '/etc/passwd'), 'unsupported entry type'];
        yield 'hardlink' => [$base()->hardlink(self::ROOT.'/link', self::ROOT.'/a'), 'unsupported entry type'];
        yield 'device' => [$base()->device(self::ROOT.'/dev'), 'unsupported entry type'];
        yield 'absolute path' => [$base()->file('/etc/cron.d/x', 'x'), 'absolute'];
        yield 'parent traversal' => [$base()->file('../evil.php', 'x'), 'traversal'];
        yield 'nested traversal' => [$base()->file(self::ROOT.'/a/../../evil.php', 'x'), 'traversal'];
        yield 'other root' => [$base()->file('other/evil.php', 'x'), 'outside'];
        yield 'root prefix trick' => [$base()->file(self::ROOT.'-evil/x.php', 'x'), 'outside'];
        yield 'backslash' => [$base()->file(self::ROOT.'\\..\\evil.php', 'x'), 'backslash'];
        yield 'windows drive' => [$base()->file('C:/evil.php', 'x'), 'outside'];
        yield 'setuid' => [$base()->file(self::ROOT.'/suid', 'x', 0o4755), 'mode'];
        yield 'duplicate' => [$base()->file(self::ROOT.'/a', 'x')->file(self::ROOT.'/a', 'y'), 'duplicate'];
        yield 'duplicate via dot segment' => [$base()->file(self::ROOT.'/a', 'x')->file(self::ROOT.'/./a', 'y'), 'duplicate'];
        yield 'pax path traversal' => [$base()->pax(['path' => '../evil.php'])->file(self::ROOT.'/ok', 'x'), 'traversal'];
        yield 'pax linkpath' => [$base()->pax(['linkpath' => '/etc/passwd'])->file(self::ROOT.'/ok', 'x'), 'pax'];
        yield 'gnu longname traversal' => [$base()->gnuLongName('../../evil.php')->file(self::ROOT.'/ok', 'x'), 'traversal'];
        yield 'no root directory entry first' => [new TarBuilder()->file(self::ROOT.'/a', 'x'), 'root'];
        yield 'empty path' => [$base()->pax(['path' => ''])->file(self::ROOT.'/ok', 'x'), 'empty'];
        yield 'nul in pax path' => [$base()->pax(['path' => self::ROOT."/a\0b"])->file(self::ROOT.'/ok', 'x'), 'control'];
    }

    #[DataProvider('unsafeArchives')]
    public function testRejectsUnsafeArchives(TarBuilder $tar, string $reason): void
    {
        $path = $this->write($tar->file(self::ROOT.'/zz-last', 'x'));

        $this->expectException(UnsafeArchive::class);
        $this->expectExceptionMessageMatches('/'.preg_quote($reason, '/').'/i');
        $this->inspector()->inspect($path, self::ROOT);
    }

    public function testRejectsCorruptHeaderChecksum(): void
    {
        $tar = self::valid()->tar();
        $tar[600] = 'X';
        $path = $this->tmp();
        file_put_contents($path, (string) gzencode($tar));

        $this->expectException(UnsafeArchive::class);
        $this->expectExceptionMessageMatches('/checksum/i');
        $this->inspector()->inspect($path, self::ROOT);
    }

    public function testRejectsTruncatedArchive(): void
    {
        $tar = substr(self::valid()->tar(false), 0, 512 * 3 + 100);
        $path = $this->tmp();
        file_put_contents($path, (string) gzencode($tar));

        $this->expectException(UnsafeArchive::class);
        $this->expectExceptionMessageMatches('/truncated/i');
        $this->inspector()->inspect($path, self::ROOT);
    }

    public function testRejectsArchiveWithoutEndMarker(): void
    {
        $path = $this->tmp();
        self::valid()->writeTo($path, false);

        $this->expectException(UnsafeArchive::class);
        $this->expectExceptionMessageMatches('/end/i');
        $this->inspector()->inspect($path, self::ROOT);
    }

    public function testRejectsNonGzipFile(): void
    {
        $path = $this->tmp();
        file_put_contents($path, self::valid()->tar());

        $this->expectException(UnsafeArchive::class);
        $this->inspector()->inspect($path, self::ROOT);
    }

    public function testRejectsMissingFile(): void
    {
        $this->expectException(UnsafeArchive::class);
        $this->inspector()->inspect('/nonexistent/keystead.tar.gz', self::ROOT);
    }

    public function testEnforcesTotalSizeLimit(): void
    {
        $path = $this->write(new TarBuilder()->directory(self::ROOT)->file(self::ROOT.'/big', str_repeat('x', 2000)));

        $this->expectException(UnsafeArchive::class);
        $this->expectExceptionMessageMatches('/size limit/i');
        new ArchiveInspector(new TarGzReader(), new ArchiveLimits(maxTotalBytes: 1000))->inspect($path, self::ROOT);
    }

    public function testEnforcesEntryLimit(): void
    {
        $tar = new TarBuilder()->directory(self::ROOT);
        for ($i = 0; $i < 5; ++$i) {
            $tar->file(self::ROOT.'/f'.$i, 'x');
        }
        $path = $this->write($tar);

        $this->expectException(UnsafeArchive::class);
        $this->expectExceptionMessageMatches('/too many entries/i');
        new ArchiveInspector(new TarGzReader(), new ArchiveLimits(maxEntries: 3))->inspect($path, self::ROOT);
    }

    public function testJoinsUstarPrefixAndName(): void
    {
        $tar = new TarBuilder()->directory(self::ROOT)
            ->raw(TarBuilder::header('bin/tool', '0', 3, 0o755, '', self::ROOT).str_pad('abc', 512, "\0"));
        $path = $this->write($tar);

        self::assertSame(1, $this->inspector()->inspect($path, self::ROOT)->files);
    }

    public function testPaxSizeOverridesHeaderSize(): void
    {
        $tar = new TarBuilder()->directory(self::ROOT)->pax(['size' => '3'])
            ->raw(TarBuilder::header(self::ROOT.'/a', '0', 0, 0o644).str_pad('abc', 512, "\0"));
        $path = $this->write($tar);

        self::assertSame(3, $this->inspector()->inspect($path, self::ROOT)->totalBytes);
    }

    public function testEmptyNumericFieldMeansZero(): void
    {
        $header = TarBuilder::header(self::ROOT.'/a', '0', 0, 0o644);
        $header = TarBuilder::withChecksum(substr_replace($header, str_repeat("\0", 8), 100, 8));
        $path = $this->write(new TarBuilder()->directory(self::ROOT)->raw($header));

        self::assertSame(1, $this->inspector()->inspect($path, self::ROOT)->files);
    }

    /**
     * @return iterable<string, array{TarBuilder, string}>
     */
    public static function malformedArchives(): iterable
    {
        $base = static fn (): TarBuilder => new TarBuilder()->directory(self::ROOT);
        $header = TarBuilder::header(self::ROOT.'/a', '0', 1, 0o644);

        yield 'directory with data' => [$base()->entry(self::ROOT.'/d/', '5', 'data', 0o755), 'directory entry with data'];
        yield 'oversized pax header' => [$base()->pax(['comment' => str_repeat('a', 70_000)]), 'metadata header too large'];
        yield 'invalid pax size' => [$base()->pax(['size' => '-1']), 'invalid pax size'];
        yield 'pax record without space' => [$base()->entry('p', 'x', 'garbage', 0o644), 'malformed pax header'];
        yield 'pax bad length' => [$base()->entry('p', 'x', "0 path=x\n", 0o644), 'malformed pax header'];
        yield 'pax length mismatch' => [$base()->entry('p', 'x', "50 path=x\n", 0o644), 'malformed pax header'];
        yield 'pax record without equals' => [$base()->entry('p', 'x', "9 pathxx\n", 0o644), 'malformed pax header'];
        yield 'binary size field' => [$base()->raw(TarBuilder::withChecksum(substr_replace($header, "\x80".str_repeat("\0", 11), 124, 12)).str_repeat("\0", 512)), 'binary encoding'];
        yield 'invalid octal mode' => [$base()->raw(TarBuilder::withChecksum(substr_replace($header, "0000999\0", 100, 8)).str_repeat("\0", 512)), 'invalid mode field'];
        yield 'path too long' => [$base()->pax(['path' => self::ROOT.'/'.str_repeat('a/', 2100)])->file('x', 'x'), 'path too long'];
    }

    #[DataProvider('malformedArchives')]
    public function testRejectsMalformedArchives(TarBuilder $tar, string $reason): void
    {
        $path = $this->write($tar);

        $this->expectException(UnsafeArchive::class);
        $this->expectExceptionMessageMatches('/'.preg_quote($reason, '/').'/i');
        $this->inspector()->inspect($path, self::ROOT);
    }

    public function testRejectsSingleEndBlock(): void
    {
        $path = $this->tmp();
        file_put_contents($path, (string) gzencode(self::valid()->tar(false).str_repeat("\0", 512)));

        $this->expectException(UnsafeArchive::class);
        $this->expectExceptionMessageMatches('/end-of-archive/i');
        $this->inspector()->inspect($path, self::ROOT);
    }

    public function testRejectsEmptyArchive(): void
    {
        $path = $this->tmp();
        file_put_contents($path, (string) gzencode(str_repeat("\0", 1024)));

        $this->expectException(UnsafeArchive::class);
        $this->expectExceptionMessageMatches('/empty archive/i');
        $this->inspector()->inspect($path, self::ROOT);
    }

    public function testRejectsInvalidRootName(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->inspector()->inspect($this->write(self::valid()), '../x');
    }

    private static function valid(): TarBuilder
    {
        return new TarBuilder()
            ->directory(self::ROOT)
            ->directory(self::ROOT.'/bin')
            ->file(self::ROOT.'/bin/console', '<?php // console', 0o755)
            ->directory(self::ROOT.'/public')
            ->file(self::ROOT.'/public/hello.txt', 'hello');
    }

    private function inspector(): ArchiveInspector
    {
        return new ArchiveInspector(new TarGzReader(), new ArchiveLimits());
    }

    private function write(TarBuilder $tar): string
    {
        return $tar->writeTo($this->tmp());
    }

    private function tmp(): string
    {
        $path = sys_get_temp_dir().'/keystead-tar-'.bin2hex(random_bytes(6)).'.tar.gz';
        $this->files[] = $path;

        return $path;
    }
}
