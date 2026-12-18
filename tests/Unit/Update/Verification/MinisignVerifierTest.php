<?php

declare(strict_types=1);

namespace Keystead\Tests\Unit\Update\Verification;

use Keystead\Tests\Support\MinisignTestSigner;
use Keystead\Update\Verification\MinisignPublicKey;
use Keystead\Update\Verification\MinisignSignature;
use Keystead\Update\Verification\MinisignVerifier;
use Keystead\Update\Verification\TrustedKeys;
use Keystead\Update\Verification\VerificationError;
use Keystead\Update\Verification\VerificationFailed;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

#[CoversClass(MinisignVerifier::class)]
#[CoversClass(MinisignSignature::class)]
#[CoversClass(MinisignPublicKey::class)]
#[CoversClass(VerificationFailed::class)]
final class MinisignVerifierTest extends TestCase
{
    private const string FIXTURES = __DIR__.'/../../../Fixtures/Update/v0.1.0-alpha.2';

    public function testVerifiesARealReleaseSignedWithMinisign(): void
    {
        $verifier = new MinisignVerifier(TrustedKeys::all());

        $comment = $verifier->verify(self::sums(), MinisignSignature::fromString(self::sig()));

        self::assertSame('keystead v0.1.0-alpha.2 SHA256SUMS', $comment);
    }

    public function testRejectsSignatureFromAKeyThatIsNotTrusted(): void
    {
        $backupOnly = new MinisignVerifier([TrustedKeys::all()[1]]);

        $this->assertFails(VerificationError::UntrustedKey, static fn () => $backupOnly->verify(self::sums(), MinisignSignature::fromString(self::sig())));
    }

    public function testRejectsModifiedMessage(): void
    {
        $verifier = new MinisignVerifier(TrustedKeys::all());

        $this->assertFails(VerificationError::InvalidSignature, static fn () => $verifier->verify(self::sums().' ', MinisignSignature::fromString(self::sig())));
    }

    public function testRejectsModifiedSignatureBytes(): void
    {
        $lines = self::signatureLines();
        $raw = (string) base64_decode($lines[1], true);
        $raw[20] = \chr(\ord($raw[20]) ^ 0x01);
        $lines[1] = base64_encode($raw);
        $verifier = new MinisignVerifier(TrustedKeys::all());

        $this->assertFails(VerificationError::InvalidSignature, static fn () => $verifier->verify(self::sums(), MinisignSignature::fromString(implode("\n", $lines))));
    }

    public function testRejectsModifiedTrustedComment(): void
    {
        $replayed = str_replace('v0.1.0-alpha.2', 'v9.9.9', self::sig());
        $verifier = new MinisignVerifier(TrustedKeys::all());

        $this->assertFails(VerificationError::InvalidTrustedComment, static fn () => $verifier->verify(self::sums(), MinisignSignature::fromString($replayed)));
    }

    public function testRejectsLegacyNonPrehashedSignatures(): void
    {
        $signer = new MinisignTestSigner();
        $verifier = new MinisignVerifier([$signer->publicKey()]);
        $legacy = $signer->sign('hello', 'comment', 'Ed');

        $this->assertFails(VerificationError::UnsupportedAlgorithm, static fn () => $verifier->verify('hello', MinisignSignature::fromString($legacy)));
    }

    public function testAcceptsTestSignerSignatures(): void
    {
        $signer = new MinisignTestSigner();
        $verifier = new MinisignVerifier([TrustedKeys::all()[0], $signer->publicKey()]);

        self::assertSame('c', $verifier->verify('m', MinisignSignature::fromString($signer->sign('m', 'c'))));
    }

    public function testRejectsKeyIdCollisionWithDifferentKey(): void
    {
        $realActive = TrustedKeys::all()[0];
        $impostor = new MinisignTestSigner($realActive->keyId());
        $impostorId = $impostor->publicKey()->keyIdHex();
        self::assertSame($realActive->keyIdHex(), $impostorId);

        $verifier = new MinisignVerifier([$realActive]);

        $this->assertFails(VerificationError::InvalidSignature, static fn () => $verifier->verify('m', MinisignSignature::fromString($impostor->sign('m', 'c'))));
    }

    public function testRequiresAtLeastOneTrustedKey(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new MinisignVerifier([]);
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function malformedSignatures(): iterable
    {
        $lines = self::signatureLines();

        yield 'empty' => [''];
        yield 'three lines' => [implode("\n", \array_slice($lines, 0, 3))];
        yield 'five lines' => [implode("\n", $lines)."\nextra"];
        yield 'bad untrusted comment' => ['comment: x'."\n".implode("\n", \array_slice($lines, 1))];
        yield 'bad trusted comment prefix' => [$lines[0]."\n".$lines[1]."\ncomment: x\n".$lines[3]];
        yield 'signature not base64' => [$lines[0]."\n!!!\n".$lines[2]."\n".$lines[3]];
        yield 'signature wrong length' => [$lines[0]."\n".base64_encode('ED'.str_repeat("\1", 60))."\n".$lines[2]."\n".$lines[3]];
        yield 'global signature wrong length' => [$lines[0]."\n".$lines[1]."\n".$lines[2]."\n".base64_encode('short')];
        yield 'control character in trusted comment' => [$lines[0]."\n".$lines[1]."\ntrusted comment: a\tb\n".$lines[3]];
        yield 'invalid utf-8 in trusted comment' => [$lines[0]."\n".$lines[1]."\ntrusted comment: \xff\xfe\n".$lines[3]];
    }

    #[DataProvider('malformedSignatures')]
    public function testRejectsMalformedSignatureFiles(string $contents): void
    {
        $this->assertFails(VerificationError::MalformedSignature, static fn () => MinisignSignature::fromString($contents));
    }

    private function assertFails(VerificationError $expected, callable $action): void
    {
        try {
            $action();
            self::fail('Expected VerificationFailed with '.$expected->name);
        } catch (VerificationFailed $e) {
            self::assertSame($expected, $e->error, $e->getMessage());
        }
    }

    /**
     * @return array{string, string, string, string}
     */
    private static function signatureLines(): array
    {
        $lines = explode("\n", rtrim(self::sig()));
        self::assertCount(4, $lines);

        return [$lines[0], $lines[1], $lines[2], $lines[3]];
    }

    private static function sums(): string
    {
        return (string) file_get_contents(self::FIXTURES.'/SHA256SUMS');
    }

    private static function sig(): string
    {
        return (string) file_get_contents(self::FIXTURES.'/SHA256SUMS.minisig');
    }
}
