<?php

declare(strict_types=1);

namespace Keystead\Tests\Unit\Vault;

use Keystead\Vault\Domain\ItemMetadata;
use Keystead\Vault\Domain\SecretFields;
use Keystead\Vault\Domain\Text;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

#[CoversClass(ItemMetadata::class)]
#[CoversClass(SecretFields::class)]
#[CoversClass(Text::class)]
final class VaultValuesTest extends TestCase
{
    public function testMetadataIsNormalised(): void
    {
        $meta = new ItemMetadata('  Mail  ', ' postmaster ', ' https://mail.example.com ', ['Mail', 'mail', 'Infra']);

        self::assertSame('Mail', $meta->trimmedTitle());
        self::assertSame('postmaster', $meta->trimmedUsername());
        self::assertSame('https://mail.example.com', $meta->trimmedUrl());
        self::assertSame(['mail', 'Infra'], $meta->tags, 'tags are unique without regard to case');
        self::assertSame('SSH://host:22', new ItemMetadata('t', '', 'SSH://host:22')->trimmedUrl(), 'allowed schemes in any case');
    }

    /**
     * @param list<string> $tags
     */
    #[DataProvider('invalidMetadata')]
    public function testInvalidMetadataIsRejected(string $title, string $username, string $url, array $tags): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new ItemMetadata($title, $username, $url, $tags);
    }

    /** @return iterable<string, array{string, string, string, list<string>}> */
    public static function invalidMetadata(): iterable
    {
        yield 'empty title' => [' ', '', '', []];
        yield 'long title' => [str_repeat('x', 191), '', '', []];
        yield 'control in user' => ['t', "a\x00b", '', []];
        yield 'url without scheme' => ['t', '', 'example.com', []];
        yield 'newline in url' => ['t', '', "https://a\nb", []];
        yield 'javascript scheme' => ['t', '', 'javascript://%0aalert(1)', []];
        yield 'data scheme' => ['t', '', 'data://text/html,x', []];
        yield 'file scheme' => ['t', '', 'file:///etc/passwd', []];
        yield 'too many tags' => ['t', '', '', array_map(static fn (int $i): string => 'tag'.$i, range(1, 21))];
        yield 'long tag' => ['t', '', '', [str_repeat('x', 51)]];
    }

    public function testSecretFieldsHideTheirValues(): void
    {
        $fields = new SecretFields(['password' => 'hunter2', 'api_key' => 'k']);

        self::assertSame(['api_key', 'password'], $fields->names());
        self::assertSame('hunter2', $fields->get('password'));
        self::assertNull($fields->get('nope'));
        self::assertStringNotContainsString('hunter2', print_r($fields, true));

        $this->expectException(\LogicException::class);
        serialize($fields);
    }

    /**
     * @param array<string, string> $values
     */
    #[DataProvider('invalidFields')]
    public function testInvalidSecretFieldsAreRejected(array $values): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new SecretFields($values);
    }

    /** @return iterable<string, array{array<string, string>}> */
    public static function invalidFields(): iterable
    {
        yield 'bad name' => [['Pass Word' => 'x']];
        yield 'too large' => [['password' => str_repeat('x', 65537)]];
        yield 'invalid utf-8' => [['password' => "\xC3"]];
        yield 'too many' => [array_combine(array_map(static fn (int $i): string => 'f'.$i, range(1, 51)), array_fill(0, 51, 'x'))];
    }
}
