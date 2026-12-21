<?php

declare(strict_types=1);

namespace Keystead\Tests\Unit\Import;

use Keystead\Import\ImportFormat;
use Keystead\Import\ImportPlan;
use Keystead\Import\PlannedEntry;
use Keystead\Import\Planner;
use Keystead\Import\Source\ParsedFile;
use Keystead\Import\Source\RawEntry;
use Keystead\Import\StagedImport;
use Keystead\Vault\Domain\ImportedItem;
use Keystead\Vault\Domain\ItemType;
use Keystead\Vault\Vault;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

#[CoversClass(Planner::class)]
#[CoversClass(ImportPlan::class)]
#[CoversClass(PlannedEntry::class)]
#[CoversClass(StagedImport::class)]
#[CoversClass(ImportedItem::class)]
final class PlannerTest extends TestCase
{
    public function testKeePassEntriesBecomeItems(): void
    {
        $plan = new Planner()->plan(ImportFormat::KeePassXml->read((string) file_get_contents(__DIR__.'/../../Fixtures/Import/keepass.xml')), true);

        self::assertFalse($plan->hasErrors());
        self::assertSame(2, $plan->folders, 'Internet and Internet/Banking');
        $items = $plan->items();
        [$mail, $shop, $bank] = [self::at($items, 0), self::at($items, 1), self::at($items, 2)];

        self::assertSame(ItemType::Login, $mail->type);
        self::assertSame('Mail server', $mail->metadata->title);
        self::assertSame(['infra', 'mail'], $mail->metadata->tags);
        self::assertSame(['notes', 'password', 'pin_code', 'totp'], $mail->secrets->names());
        self::assertSame('4711', $mail->secrets->get('pin_code'));

        self::assertSame('https://shop.example.com/login', $shop->metadata->url);
        self::assertSame(['url_scheme_added'], self::at($plan->entries, 1)->warnings);
        self::assertSame(['password'], $shop->secrets->names(), 'empty values are not stored');

        self::assertSame(['Internet', 'Banking'], $bank->path);
        self::assertSame('account-42', $bank->metadata->title, 'a missing title is derived from the user name');
        self::assertSame('', $bank->metadata->url);
        self::assertSame('cmd://putty.exe', $bank->secrets->get('url'), 'a URL Keystead cannot link to is kept');
        self::assertSame(['title_derived', 'url_kept_as_field'], array_values(array_intersect(['title_derived', 'url_kept_as_field'], self::at($plan->entries, 2)->warnings)));
    }

    public function testBitwardenNotesAndExtraUrls(): void
    {
        $plan = new Planner()->plan(ImportFormat::BitwardenJson->read((string) file_get_contents(__DIR__.'/../../Fixtures/Import/bitwarden.json')), true);
        $items = $plan->items();
        [$jump, $wifi, $card] = [self::at($items, 0), self::at($items, 1), self::at($items, 2)];

        self::assertSame('ssh://jump.example.com', $jump->metadata->url);
        self::assertSame('https://jump.example.com/web', $jump->secrets->get('url_2'));
        self::assertSame(['enabled', 'notes', 'password', 'port', 'recovery_code', 'totp', 'url_2'], $jump->secrets->names());
        self::assertSame(ItemType::Note, $wifi->type);
        self::assertSame(ItemType::Note, $card->type);
        self::assertSame('J Doe', $card->secrets->get('cardholder_name'));
        self::assertSame(2, $plan->folders, 'Work and Work/Servers');
    }

    public function testFlatImportsIgnoreFolders(): void
    {
        $plan = new Planner()->plan(new ParsedFile([new RawEntry(false, ['A', 'B'], 'T')]), false);

        self::assertSame([], self::at($plan->items(), 0)->path);
        self::assertSame(0, $plan->folders);
    }

    public function testAdjustments(): void
    {
        $plan = new Planner()->plan(new ParsedFile([
            new RawEntry(false, ["Fol\nder", ''], "Two\nlines", 'user', ['10.0.0.1:8443/admin'], 'p', "a\r\nb", tags: ['x', str_repeat('t', 51), 'X'], fields: [
                ['name' => 'Password', 'value' => 'second'],
                ['name' => 'Größe', 'value' => '1'],
                ['name' => '123', 'value' => '2'],
                ['name' => '', 'value' => '3'],
                ['name' => 'Größe', 'value' => '4'],
            ]),
            new RawEntry(true, [], '', 'note-user', ['https://example.com']),
            new RawEntry(false, [], ''),
        ]), true);

        self::assertFalse($plan->hasErrors());
        $items = $plan->items();
        [$login, $note, $empty] = [self::at($items, 0), self::at($items, 1), self::at($items, 2)];
        self::assertSame(['Fol der', Planner::UNNAMED_FOLDER], $login->path);
        self::assertSame('Two lines', $login->metadata->title);
        self::assertSame('https://10.0.0.1:8443/admin', $login->metadata->url);
        self::assertSame(['x'], $login->metadata->tags);
        self::assertSame("a\nb", $login->secrets->get('notes'));
        self::assertSame('second', $login->secrets->get('password_2'), 'a field never replaces a standard one');
        self::assertSame('1', $login->secrets->get('groesse'));
        self::assertSame('4', $login->secrets->get('groesse_2'));
        self::assertSame('2', $login->secrets->get('field_123'));
        self::assertSame('3', $login->secrets->get('field'));
        self::assertSame(['url_scheme_added', 'line_breaks', 'tags_dropped'], self::at($plan->entries, 0)->warnings);

        self::assertSame('', $note->metadata->username, 'notes have no user name in their metadata');
        self::assertSame('note-user', $note->secrets->get('username'));
        self::assertSame('https://example.com', $note->secrets->get('url'));
        self::assertSame('note-user', $note->metadata->title);

        self::assertSame(Planner::UNTITLED, $empty->metadata->title);
    }

    public function testUrlsWithCredentialsStayOutOfTheMetadata(): void
    {
        $plan = new Planner()->plan(new ParsedFile([
            new RawEntry(false, [], 'a', urls: ['https://admin:pw@router.example.com/']),
            new RawEntry(false, [], 'b', urls: ['https://api.example.com/hook?x=1&token=abc']),
            new RawEntry(false, [], 'c', urls: ['https://example.com/?page=2']),
        ]), true);
        [$a, $b, $c] = [self::at($plan->items(), 0), self::at($plan->items(), 1), self::at($plan->items(), 2)];

        self::assertSame('', $a->metadata->url);
        self::assertSame('https://admin:pw@router.example.com/', $a->secrets->get('url'));
        self::assertSame(['url_with_credentials'], self::at($plan->entries, 0)->warnings);
        self::assertSame('', $b->metadata->url);
        self::assertSame('https://example.com/?page=2', $c->metadata->url);
    }

    public function testManyFieldsAreRefusedBeforeNaming(): void
    {
        $fields = array_fill(0, 20_000, ['name' => 'x', 'value' => 'v']);
        $started = microtime(true);
        $plan = new Planner()->plan(new ParsedFile([new RawEntry(false, [], 't', fields: $fields)]), true);

        self::assertSame('too_many_fields', self::at($plan->entries, 0)->error);
        self::assertLessThan(1.0, microtime(true) - $started);
    }

    public function testWhatDoesNotFitBlocksTheWholeImport(): void
    {
        $fields = [];
        for ($i = 0; $i < 50; ++$i) {
            $fields[] = ['name' => 'f'.$i, 'value' => 'v'];
        }
        $plan = new Planner()->plan(new ParsedFile([
            new RawEntry(false, [], 'fine'),
            new RawEntry(false, [], str_repeat('t', 191)),
            new RawEntry(false, [], 'u', str_repeat('u', 257)),
            new RawEntry(false, [str_repeat('f', 191)], 'f'),
            new RawEntry(false, array_fill(0, Vault::MAX_DEPTH + 1, 'd'), 'd'),
            new RawEntry(false, [], 'many', password: 'p', fields: $fields),
            new RawEntry(false, [], 'big', notes: str_repeat('n', 65537)),
        ]), true);

        self::assertTrue($plan->hasErrors());
        self::assertSame(
            [2 => 'title_too_long', 3 => 'username_too_long', 4 => 'folder_name_too_long', 5 => 'too_deep', 6 => 'too_many_fields', 7 => 'value_too_large'],
            array_column(array_map(static fn (PlannedEntry $e): array => [$e->number, $e->error], $plan->errors()), 1, 0),
        );
        $this->expectException(\LogicException::class);
        $plan->items();
    }

    public function testStagedImportsRoundTrip(): void
    {
        $file = ImportFormat::BitwardenJson->read((string) file_get_contents(__DIR__.'/../../Fixtures/Import/bitwarden.json'));
        $staged = StagedImport::fromJson(new StagedImport(ImportFormat::BitwardenJson, true, $file)->toJson());

        self::assertSame(ImportFormat::BitwardenJson, $staged->format);
        self::assertTrue($staged->keepFolders);
        self::assertSame($file->skipped, $staged->file->skipped);
        self::assertEquals(
            array_map(static fn (RawEntry $e): array => $e->toArray(), $file->entries),
            array_map(static fn (RawEntry $e): array => $e->toArray(), $staged->file->entries),
        );

        $this->expectException(\UnexpectedValueException::class);
        StagedImport::fromJson('{"format":"other","keep_folders":true,"skipped":[],"entries":[]}');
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
