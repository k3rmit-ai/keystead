<?php

declare(strict_types=1);

namespace Keystead\Tests\Unit\Tenancy;

use Keystead\Tenancy\Login\InvalidLoginName;
use Keystead\Tenancy\Login\LoginName;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

#[CoversClass(LoginName::class)]
final class LoginNameTest extends TestCase
{
    #[DataProvider('validLogins')]
    public function testValidLogins(string $login, string $prefix, string $username): void
    {
        $name = LoginName::parse($login);

        self::assertSame($prefix, $name->prefix->value);
        self::assertSame($username, $name->username);
        self::assertSame($prefix.'\\'.$username, (string) $name);
    }

    /** @return iterable<string, array{string, string, string}> */
    public static function validLogins(): iterable
    {
        yield 'plain' => ['ACME\\jdoe', 'ACME', 'jdoe'];
        yield 'lower-case prefix' => ['acme\\jdoe', 'ACME', 'jdoe'];
        yield 'user name keeps its case' => ['acme\\J.Doe', 'ACME', 'J.Doe'];
        yield 'unicode user name' => ['ACME\\jürgen', 'ACME', 'jürgen'];
        yield 'space inside user name' => ['ACME\\John Doe', 'ACME', 'John Doe'];
    }

    #[DataProvider('invalidLogins')]
    public function testInvalidLoginsAreRejected(string $login): void
    {
        $this->expectException(InvalidLoginName::class);
        LoginName::parse($login);
    }

    /** @return iterable<string, array{string}> */
    public static function invalidLogins(): iterable
    {
        yield 'empty' => [''];
        yield 'no prefix separator' => ['jdoe'];
        yield 'upn' => ['jdoe@acme.example'];
        yield 'empty prefix' => ['\\jdoe'];
        yield 'empty user' => ['ACME\\'];
        yield 'two separators' => ['ACME\\sub\\jdoe'];
        yield 'invalid prefix' => ['AC ME\\jdoe'];
        yield 'prefix too long' => ['ABCDEFGHIJKLMNOP\\jdoe'];
        yield 'leading space in user' => ['ACME\\ jdoe'];
        yield 'trailing space in user' => ['ACME\\jdoe '];
        yield 'control character' => ["ACME\\jd\x00oe"];
        yield 'newline' => ["ACME\\jdoe\n"];
        yield 'line separator' => ["ACME\\jd\u{2028}oe"];
        yield 'invalid utf-8' => ["ACME\\jd\xC3"];
        yield 'user too long' => ['ACME\\'.str_repeat('a', LoginName::MAX_USERNAME_LENGTH + 1)];
    }

    public function testUserNameAtMaximumLengthIsAccepted(): void
    {
        $user = str_repeat('a', LoginName::MAX_USERNAME_LENGTH);

        self::assertSame($user, LoginName::parse('ACME\\'.$user)->username);
    }
}
