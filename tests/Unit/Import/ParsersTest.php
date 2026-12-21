<?php

declare(strict_types=1);

namespace Keystead\Tests\Unit\Import;

use Keystead\Import\ImportFormat;
use Keystead\Import\Source\BitwardenCsvParser;
use Keystead\Import\Source\BitwardenJsonParser;
use Keystead\Import\Source\Csv;
use Keystead\Import\Source\KeePassCsvParser;
use Keystead\Import\Source\KeePassXmlParser;
use Keystead\Import\Source\ParsedFile;
use Keystead\Import\Source\Paths;
use Keystead\Import\Source\RawEntry;
use Keystead\Import\Source\UnreadableFile;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

#[CoversClass(ImportFormat::class)]
#[CoversClass(KeePassXmlParser::class)]
#[CoversClass(KeePassCsvParser::class)]
#[CoversClass(BitwardenJsonParser::class)]
#[CoversClass(BitwardenCsvParser::class)]
#[CoversClass(Csv::class)]
#[CoversClass(Paths::class)]
#[CoversClass(ParsedFile::class)]
#[CoversClass(RawEntry::class)]
#[CoversClass(UnreadableFile::class)]
final class ParsersTest extends TestCase
{
    public function testKeePassXml(): void
    {
        $file = ImportFormat::KeePassXml->read(self::fixture('keepass.xml'));

        self::assertCount(3, $file->entries, 'history and recycle bin entries are not entries');
        self::assertSame(['attachments' => 1, 'history' => 2, 'recycle_bin' => 2], $file->skipped);

        [$mail, $shop, $bank] = [self::at($file->entries, 0), self::at($file->entries, 1), self::at($file->entries, 2)];
        self::assertSame([], $mail->path, 'the root group itself is not a folder');
        self::assertSame('Mail server', $mail->title);
        self::assertSame('postmaster', $mail->username);
        self::assertSame(['https://mail.example.com'], $mail->urls);
        self::assertSame('root-pw-1', $mail->password());
        self::assertSame("line 1\nline 2", $mail->notes());
        self::assertSame('otpauth://totp/x?secret=JBSWY3DPEHPK3PXP', $mail->totp());
        self::assertSame(['infra', 'mail'], $mail->tags);
        self::assertSame([['name' => 'PIN Code', 'value' => '4711']], $mail->fields());
        self::assertFalse($mail->note);

        self::assertSame(['Internet'], $shop->path);
        self::assertSame(['shop.example.com/login'], $shop->urls);
        self::assertSame(['Internet', 'Banking'], $bank->path);
        self::assertSame('', $bank->title);
    }

    public function testKeePassXmlRefusesDocumentTypeDeclarations(): void
    {
        $billionLaughs = '<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;">]><KeePassFile><Root><Group><Entry><String><Key>Title</Key><Value>&lol2;</Value></String></Entry></Group></Root></KeePassFile>';
        $external = '<?xml version="1.0"?><!doctype x SYSTEM "file:///etc/passwd"><KeePassFile/>';

        foreach ([$billionLaughs, $external] as $xml) {
            try {
                ImportFormat::KeePassXml->read($xml);
                self::fail('A document type declaration must be refused.');
            } catch (UnreadableFile $e) {
                self::assertSame(UnreadableFile::DOCTYPE, $e->reason);
            }
        }
    }

    public function testKeePassCsvFromKeePassXc(): void
    {
        $file = ImportFormat::KeePassCsv->read(self::fixture('keepassxc.csv'));

        self::assertCount(2, $file->entries);
        [$router, $forum] = [self::at($file->entries, 0), self::at($file->entries, 1)];
        self::assertSame([], $router->path, 'the shared root group is dropped');
        self::assertSame(['192.168.1.1'], $router->urls);
        self::assertSame([], $router->fields(), 'bookkeeping columns are no fields');
        self::assertSame(['Internet'], $forum->path);
        self::assertSame("multi\r\nline \"quoted\"", $forum->notes());
        self::assertSame('otpauth://totp/f?secret=ABC', $forum->totp());
    }

    public function testKeePassCsvFromKeePass2WithByteOrderMark(): void
    {
        $file = ImportFormat::KeePassCsv->read(self::fixture('keepass2.csv'));

        self::assertCount(1, $file->entries);
        $bank = self::at($file->entries, 0);
        self::assertSame('Bank', $bank->title);
        self::assertSame('jdoe', $bank->username);
        self::assertSame('b4nk;pw', $bank->password(), 'a separator inside quotes is data');
        self::assertSame('note', $bank->notes());
        self::assertSame([['name' => 'customer no', 'value' => 'C-1']], $bank->fields(), 'unknown columns become fields');
    }

    public function testSemicolonSeparatedCsv(): void
    {
        $file = ImportFormat::KeePassCsv->read("Title;Username;Password\nA;u;p;\n");

        self::assertSame('p', self::at($file->entries, 0)->password(), 'a trailing separator is tolerated');
    }

    public function testBitwardenJson(): void
    {
        $file = ImportFormat::BitwardenJson->read(self::fixture('bitwarden.json'));

        self::assertCount(3, $file->entries);
        self::assertSame(['linked_fields' => 1, 'passkeys' => 1, 'trash' => 1], $file->skipped);

        [$jump, $wifi, $card] = [self::at($file->entries, 0), self::at($file->entries, 1), self::at($file->entries, 2)];
        self::assertSame(['Work', 'Servers'], $jump->path);
        self::assertSame(['ssh://jump.example.com', 'https://jump.example.com/web'], $jump->urls);
        self::assertSame('jump-pw', $jump->password());
        self::assertSame('JBSWY3DPEHPK3PXP', $jump->totp());
        self::assertSame([
            ['name' => 'Port', 'value' => '2222'],
            ['name' => 'Recovery code', 'value' => 'rc-123'],
            ['name' => 'Enabled', 'value' => 'true'],
        ], $jump->fields());

        self::assertTrue($wifi->note);
        self::assertSame([], $wifi->path);
        self::assertSame('SSID home, key 1234', $wifi->notes());

        self::assertTrue($card->note, 'cards become notes');
        self::assertSame(['Work'], $card->path);
        self::assertContains(['name' => 'cardholder Name', 'value' => 'J Doe'], $card->fields());
        self::assertContains(['name' => 'number', 'value' => '4111111111111111'], $card->fields());
    }

    public function testEncryptedBitwardenExportsAreRefused(): void
    {
        $this->expectExceptionObject(new UnreadableFile(UnreadableFile::ENCRYPTED));

        ImportFormat::BitwardenJson->read(self::fixture('bitwarden-encrypted.json'));
    }

    public function testBitwardenCsv(): void
    {
        $file = ImportFormat::BitwardenCsv->read(self::fixture('bitwarden.csv'));

        self::assertCount(2, $file->entries);
        [$chat, $recipe] = [self::at($file->entries, 0), self::at($file->entries, 1)];
        self::assertSame(['Social'], $chat->path);
        self::assertSame(['https://chat.example.com', 'https://chat2.example.com'], $chat->urls);
        self::assertSame([['name' => 'Backup', 'value' => 'bk-1'], ['name' => 'Hint', 'value' => 'blue']], $chat->fields());
        self::assertTrue($recipe->note);
        self::assertSame('flour, water', $recipe->notes());
    }

    /**
     * @return iterable<string, array{ImportFormat, string, string}>
     */
    public static function unreadable(): iterable
    {
        yield 'not UTF-8' => [ImportFormat::KeePassCsv, "Title,Password\n\xE4,x\n", UnreadableFile::NOT_UTF8];
        yield 'UTF-16 (NUL bytes)' => [ImportFormat::KeePassXml, mb_convert_encoding('<?xml version="1.0" encoding="UTF-16"?><KeePassFile/>', 'UTF-16LE', 'UTF-8'), UnreadableFile::NOT_UTF8];
        yield 'XML with too many elements' => [ImportFormat::KeePassXml, '<KeePassFile>'.str_repeat('<a/>', 250_001).'</KeePassFile>', UnreadableFile::TOO_MANY];
        yield 'JSON with too many objects' => [ImportFormat::BitwardenJson, '{"items":['.rtrim(str_repeat('{},', 100_001), ',').']}', UnreadableFile::TOO_MANY];
        yield 'empty' => [ImportFormat::BitwardenJson, " \n", UnreadableFile::EMPTY];
        yield 'too large' => [ImportFormat::KeePassCsv, str_repeat('a', ImportFormat::MAX_BYTES + 1), UnreadableFile::TOO_LARGE];
        yield 'broken XML' => [ImportFormat::KeePassXml, '<KeePassFile><Root>', UnreadableFile::MALFORMED];
        yield 'other XML' => [ImportFormat::KeePassXml, '<html><body/></html>', UnreadableFile::WRONG_FORMAT];
        yield 'broken JSON' => [ImportFormat::BitwardenJson, '{"items": [', UnreadableFile::MALFORMED];
        yield 'other JSON' => [ImportFormat::BitwardenJson, '{"foo": 1}', UnreadableFile::WRONG_FORMAT];
        yield 'JSON without entries' => [ImportFormat::BitwardenJson, '{"items": []}', UnreadableFile::EMPTY];
        yield 'Bitwarden CSV as KeePass' => [ImportFormat::KeePassCsv, self::fixture('bitwarden.csv'), UnreadableFile::COLUMNS];
        yield 'KeePass CSV as Bitwarden' => [ImportFormat::BitwardenCsv, self::fixture('keepassxc.csv'), UnreadableFile::COLUMNS];
        yield 'too many cells' => [ImportFormat::KeePassCsv, "Title,Password\na,b,c\n", UnreadableFile::MALFORMED];
        yield 'duplicate columns' => [ImportFormat::KeePassCsv, "Title,Password,Title\na,b,c\n", UnreadableFile::COLUMNS];
        yield 'unknown Bitwarden type' => [ImportFormat::BitwardenCsv, "folder,type,name\n,card,x\n", UnreadableFile::WRONG_FORMAT];
        yield 'too many entries' => [ImportFormat::KeePassCsv, "Title,Password\n".str_repeat("a,b\n", ParsedFile::MAX_ENTRIES + 1), UnreadableFile::TOO_MANY];
    }

    #[DataProvider('unreadable')]
    public function testUnreadableFiles(ImportFormat $format, string $content, string $reason): void
    {
        try {
            $format->read($content);
            self::fail('The file must be refused.');
        } catch (UnreadableFile $e) {
            self::assertSame($reason, $e->reason);
        }
    }

    public function testEntriesKeepSecretsOutOfDumpsAndSerialisation(): void
    {
        $entry = new RawEntry(false, [], 'T', 'u', [], 'very-secret');

        self::assertStringNotContainsString('very-secret', print_r($entry, true));
        $this->expectException(\LogicException::class);
        serialize($entry);
    }

    private static function fixture(string $name): string
    {
        return (string) file_get_contents(__DIR__.'/../../Fixtures/Import/'.$name);
    }

    /**
     * @template T
     *
     * @param array<int, T> $list
     *
     * @return T
     */
    private static function at(array $list, int $index): mixed
    {
        return $list[$index] ?? self::fail(\sprintf('No element %d.', $index));
    }
}
