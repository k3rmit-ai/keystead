<?php

declare(strict_types=1);

namespace Keystead\Tests\Unit\Vault;

use Keystead\Vault\Domain\CustomField;
use Keystead\Vault\Domain\CustomFields;
use Keystead\Vault\Domain\FieldKind;
use Keystead\Vault\Domain\ItemTemplate;
use Keystead\Vault\Domain\ItemType;
use Keystead\Vault\Domain\SecretFields;
use Keystead\Vault\Domain\TemplateField;
use Keystead\Vault\Domain\TotpSeed;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

#[CoversClass(ItemTemplate::class)]
#[CoversClass(TemplateField::class)]
#[CoversClass(FieldKind::class)]
#[CoversClass(CustomField::class)]
#[CoversClass(CustomFields::class)]
#[CoversClass(TotpSeed::class)]
final class ItemTemplatesTest extends TestCase
{
    public function testEveryTypeHasATemplateWithValidFieldNames(): void
    {
        foreach (ItemType::cases() as $type) {
            $template = $type->template();
            self::assertSame($type, $template->type);
            self::assertNotEmpty($template->fields);
            self::assertSame(array_unique($template->fieldNames()), $template->fieldNames(), $type->value);
            foreach ($template->fieldNames() as $name) {
                self::assertDoesNotMatchRegularExpression('/^custom_/', $name, 'custom_ is reserved for custom fields');
                new SecretFields([$name => 'x']);
            }
            self::assertContains('notes', $template->fieldNames(), $type->value.' has notes');
        }
        self::assertNull(ItemType::Card->template()->usernameLabel);
        self::assertSame(FieldKind::Totp, ItemType::Login->template()->field('totp')?->kind);
        self::assertSame('vault.field.content', ItemType::Note->template()->field('notes')?->label);
    }

    public function testCustomFieldsRoundTripWithEncryptedLabels(): void
    {
        $fields = new CustomFields([new CustomField(' Branch ', 'Hamburg', false), new CustomField('PIN', '1234')]);
        $secrets = $fields->toSecrets();
        self::assertSame(['custom_1', 'custom_2', 'custom_fields'], array_keys($secrets));
        self::assertStringContainsString('"label":"Branch"', $secrets['custom_fields'] ?? '');

        $read = CustomFields::fromSecrets(new SecretFields(['password' => 'x', ...$secrets]), ItemType::Login->template());
        self::assertSame(
            [['Branch', false, 'Hamburg'], ['PIN', true, '1234']],
            array_map(static fn (CustomField $f): array => [$f->label, $f->masked, $f->value], $read->fields),
        );
        self::assertSame([], $read->legacyNames);
        self::assertSame([], new CustomFields()->toSecrets(), 'no layout field without custom fields');
        self::assertContains('custom_20', $fields->managedNames());
    }

    public function testFieldsOfEarlierImportsAreReadAsCustomFields(): void
    {
        $read = CustomFields::fromSecrets(new SecretFields(['password' => 'x', 'url_2' => 'https://b.example', 'pin_code' => '42']), ItemType::Login->template());
        self::assertSame(['pin_code', 'url_2'], $read->legacyNames);
        self::assertSame(['pin_code', 'url_2'], array_map(static fn (CustomField $f): string => $f->label, $read->fields));
        self::assertContains('url_2', $read->managedNames(), 'replaced when saved');
    }

    public function testOnlyShownLegacyFieldsAreReplaced(): void
    {
        $values = ['password' => 'x'];
        for ($i = 1; $i <= 25; ++$i) {
            $values['field_'.$i] = 'v'.$i;
        }
        $read = CustomFields::fromSecrets(new SecretFields($values), ItemType::Login->template());
        self::assertCount(CustomFields::MAX, $read->fields);
        self::assertCount(CustomFields::MAX, $read->legacyNames, 'the five not shown are kept when the form is saved');
        $hidden = array_values(array_diff(array_keys($values), ['password'], $read->legacyNames));
        self::assertCount(5, $hidden);
        self::assertSame([], array_intersect($hidden, $read->managedNames()));
    }

    public function testDamagedLayoutDoesNotLoseValues(): void
    {
        $read = CustomFields::fromSecrets(new SecretFields(['custom_1' => 'kept', 'custom_fields' => '[{"label":""}]']), ItemType::Login->template());
        self::assertSame([['custom_1', 'kept']], array_map(static fn (CustomField $f): array => [$f->label, $f->value], $read->fields));
        $broken = CustomFields::fromSecrets(new SecretFields(['custom_fields' => 'not json']), ItemType::Login->template());
        self::assertSame([], $broken->fields);
    }

    public function testCustomFieldLimits(): void
    {
        foreach (['', '   ', str_repeat('x', 65), "tab\there"] as $label) {
            try {
                new CustomField($label, 'v');
                self::fail('label '.json_encode($label));
            } catch (\InvalidArgumentException) {
                $this->addToAssertionCount(1);
            }
        }
        $this->expectException(\InvalidArgumentException::class);
        new CustomFields(array_fill(0, 21, new CustomField('x', 'y')));
    }

    public function testTotpSeeds(): void
    {
        foreach ([
            'JBSWY3DPEHPK3PXP',
            'jbsw y3dp ehpk 3pxp',
            'otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example',
            'otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=SHA512&digits=8&period=60',
        ] as $valid) {
            self::assertTrue(TotpSeed::isValid($valid), $valid);
        }
        foreach ([
            '',
            'JBSWY3DP',
            'not base32 at all!',
            'otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=1',
            'otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=5',
            'otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=10',
            'otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=MD5',
            'otpauth://totp/x?issuer=nosecret',
            'https://totp/x?secret=JBSWY3DPEHPK3PXP',
        ] as $invalid) {
            self::assertFalse(TotpSeed::isValid($invalid), $invalid);
        }
    }
}
