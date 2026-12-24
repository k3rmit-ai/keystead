<?php

declare(strict_types=1);

namespace Keystead\Tests\Unit\Crypto;

use Keystead\Crypto\DecryptionFailed;
use Keystead\Crypto\PasswordProtectedJson;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

/**
 * Bitwarden's password-protected export format (ADR 0044), checked against
 * a file written by an independent WebCrypto implementation
 * (tools/ci/bitwarden-export.mjs; the other direction in
 * tests/js/bitwarden_export.test.mjs).
 */
#[CoversClass(PasswordProtectedJson::class)]
final class PasswordProtectedJsonTest extends TestCase
{
    private const string PASSWORD = 'correct horse battery staple';

    public function testAFileWrittenByAnotherImplementationDecrypts(): void
    {
        $document = self::fixture('protected-from-js.json');

        self::assertTrue(PasswordProtectedJson::isPasswordProtected($document));
        self::assertSame(file_get_contents(__DIR__.'/../../Fixtures/Export/plain-from-js.json'), PasswordProtectedJson::decrypt($document, self::PASSWORD));
    }

    public function testRoundTripInBitwardensLayout(): void
    {
        $json = PasswordProtectedJson::encrypt('{"encrypted":false,"items":[]}', self::PASSWORD, 5000);
        $document = json_decode($json, true, 4, \JSON_THROW_ON_ERROR);
        self::assertIsArray($document);

        self::assertSame(['encrypted', 'passwordProtected', 'salt', 'kdfType', 'kdfIterations', 'encKeyValidation_DO_NOT_EDIT', 'data'], array_keys($document));
        self::assertSame(0, $document['kdfType'] ?? null);
        $salt = $document['salt'] ?? null;
        self::assertIsString($salt);
        self::assertSame(16, \strlen((string) base64_decode($salt, true)));
        $validation = $document['encKeyValidation_DO_NOT_EDIT'] ?? null;
        self::assertIsString($validation);
        self::assertMatchesRegularExpression('#^2\.[A-Za-z0-9+/=]{24}\|[A-Za-z0-9+/=]+\|[A-Za-z0-9+/=]{44}$#', $validation);
        self::assertSame('{"encrypted":false,"items":[]}', PasswordProtectedJson::decrypt($document, self::PASSWORD));
        $default = json_decode(PasswordProtectedJson::encrypt('{}', self::PASSWORD), true, 4, \JSON_THROW_ON_ERROR);
        self::assertIsArray($default);
        self::assertSame(600000, $default['kdfIterations'] ?? null);
    }

    public function testAWrongPasswordFails(): void
    {
        $this->expectException(DecryptionFailed::class);
        PasswordProtectedJson::decrypt(self::fixture('protected-from-js.json'), 'not the password');
    }

    public function testAChangedFileFails(): void
    {
        $document = self::fixture('protected-from-js.json');
        $data = $document['data'] ?? null;
        self::assertIsString($data);
        $document['data'] = substr($data, 0, 30).('A' === $data[30] ? 'B' : 'A').substr($data, 31);

        $this->expectException(DecryptionFailed::class);
        PasswordProtectedJson::decrypt($document, self::PASSWORD);
    }

    public function testArgon2AndShortPasswordsAreRefused(): void
    {
        try {
            PasswordProtectedJson::decrypt(['kdfType' => 1] + self::fixture('protected-from-js.json'), self::PASSWORD);
            self::fail('Argon2id export accepted.');
        } catch (\InvalidArgumentException $e) {
            self::assertStringContainsString('PBKDF2', $e->getMessage());
        }
        $this->expectException(\InvalidArgumentException::class);
        PasswordProtectedJson::encrypt('{}', 'short');
    }

    /**
     * @return array<mixed>
     */
    private static function fixture(string $name): array
    {
        $document = json_decode((string) file_get_contents(__DIR__.'/../../Fixtures/Export/'.$name), true, 8, \JSON_THROW_ON_ERROR);
        self::assertIsArray($document);

        return $document;
    }
}
