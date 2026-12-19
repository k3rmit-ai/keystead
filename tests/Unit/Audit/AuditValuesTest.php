<?php

declare(strict_types=1);

namespace Keystead\Tests\Unit\Audit;

use Keystead\Audit\Actor;
use Keystead\Audit\ActorType;
use Keystead\Audit\AuditContext;
use Keystead\Audit\AuditRecord;
use Keystead\Audit\AuditText;
use Keystead\Audit\InvalidAuditEvent;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

#[CoversClass(AuditContext::class)]
#[CoversClass(AuditRecord::class)]
#[CoversClass(Actor::class)]
#[CoversClass(AuditText::class)]
final class AuditValuesTest extends TestCase
{
    public function testContextIsCanonical(): void
    {
        self::assertSame('{"a":1,"b":"x","c":null,"d":true,"e":1.0}', AuditContext::encode(['e' => 1.0, 'd' => true, 'c' => null, 'b' => 'x', 'a' => 1]));
        self::assertSame('{}', AuditContext::encode([]));
        self::assertSame('{"path":"a/b","text":"äö"}', AuditContext::encode(['text' => 'äö', 'path' => 'a/b']));
    }

    #[DataProvider('secretNames')]
    public function testNamesSuggestingSecretsAreRefused(string $name): void
    {
        $this->expectException(InvalidAuditEvent::class);
        AuditContext::encode([$name => 'x']);
    }

    /** @return iterable<string, array{string}> */
    public static function secretNames(): iterable
    {
        foreach (['password', 'new_password', 'secret', 'client_secret', 'api_token', 'private_key', 'privatekey', 'seed', 'totp_seed', 'otp', 'plaintext', 'session_id', 'cookie', 'authorization', 'credentials', 'pass_phrase'] as $name) {
            yield $name => [$name];
        }
    }

    #[DataProvider('allowedNames')]
    public function testOrdinaryNamesAreAllowed(string $name): void
    {
        self::assertStringContainsString($name, AuditContext::encode([$name => 1]));
    }

    /** @return iterable<string, array{string}> */
    public static function allowedNames(): iterable
    {
        foreach (['prefix', 'key_version', 'retired_version', 'count', 'root_key_id', 'admin_visibility', 'rotation', 'succeeded'] as $name) {
            yield $name => [$name];
        }
    }

    public function testContextLimits(): void
    {
        self::assertSame('{"v":"'.str_repeat('x', AuditContext::MAX_VALUE_LENGTH).'"}', AuditContext::encode(['v' => str_repeat('x', 10000)]));
        self::assertSame('{"v":"a?b?c"}', AuditContext::encode(['v' => "a\nb\u{202E}c"]));

        try {
            AuditContext::encode(array_fill_keys(array_map(static fn (int $i): string => 'k'.$i, range(1, 32)), str_repeat('😀', 400)));
            self::fail('Oversized context must be refused.');
        } catch (InvalidAuditEvent) {
        }

        $this->expectException(InvalidAuditEvent::class);
        AuditContext::encode(array_fill_keys(array_map(static fn (int $i): string => 'k'.$i, range(1, AuditContext::MAX_ENTRIES + 1)), 1));
    }

    /**
     * @param array<array-key, mixed> $context
     */
    #[DataProvider('invalidContexts')]
    public function testInvalidContextsAreRefused(array $context): void
    {
        $this->expectException(InvalidAuditEvent::class);
        AuditContext::encode($context);
    }

    /** @return iterable<string, array{array<mixed>}> */
    public static function invalidContexts(): iterable
    {
        yield 'upper-case name' => [['Prefix' => 1]];
        yield 'numeric name' => [[1 => 'x']];
        yield 'infinite float' => [['v' => \INF]];
        yield 'nan' => [['v' => \NAN]];
        yield 'array value' => [['v' => [1]]];
    }

    public function testHashCoversEveryField(): void
    {
        $base = self::record();
        $fields = ['chain' => 'other', 'sequence' => 8, 'previousHash' => str_repeat('b', 64), 'occurredAt' => '2026-12-19 10:00:01', 'actorType' => 'user', 'actorId' => 'u2',
            'actorLabel' => 'ACME\\other', 'action' => 'tenant.deleted', 'subjectType' => 'item', 'subjectId' => 's2', 'ip' => '10.0.0.2', 'context' => '{"a":2}'];
        $hashes = [$base->hash()];
        foreach ($fields as $field => $value) {
            $hashes[] = self::record([$field => $value])->hash();
        }
        self::assertCount(\count($hashes), array_unique($hashes));
        self::assertSame($base->hash(), self::record()->hash());
        self::assertMatchesRegularExpression('/^[0-9a-f]{64}$/', $base->hash());
        // null and empty string are different
        self::assertNotSame(self::record(['actorId' => null])->hash(), self::record(['actorId' => ''])->hash());
    }

    public function testGenesisDependsOnTheChain(): void
    {
        self::assertNotSame(AuditRecord::genesis('platform'), AuditRecord::genesis('0190f3a0-0000-7000-8000-00000000abcd'));
        self::assertSame(AuditRecord::genesis('x'), AuditRecord::genesis('x'));
    }

    public function testActors(): void
    {
        $cli = Actor::cli();
        self::assertSame(ActorType::Cli, $cli->type);
        self::assertNotSame('', $cli->label);
        self::assertSame('updater', Actor::system('updater')->label);
        self::assertSame(190, mb_strlen(Actor::of(ActorType::User, 'u', str_repeat('x', 300))->label));
        self::assertSame('bad?label', Actor::of(ActorType::User, 'u', "bad\x00label")->label);
        self::assertSame('a?', AuditText::limit("a\xC3", 10));
    }

    /**
     * @param array<string, string|int|null> $overrides
     */
    private static function record(array $overrides = []): AuditRecord
    {
        /** @var array{chain: string, sequence: int, previousHash: string, occurredAt: string, actorType: string, actorId: ?string, actorLabel: string, action: string, subjectType: ?string, subjectId: ?string, ip: ?string, context: string} $values */
        $values = $overrides + ['chain' => 'platform', 'sequence' => 7, 'previousHash' => str_repeat('a', 64), 'occurredAt' => '2026-12-19 10:00:00', 'actorType' => 'cli', 'actorId' => 'u1',
            'actorLabel' => 'root', 'action' => 'tenant.created', 'subjectType' => 'tenant', 'subjectId' => 's1', 'ip' => '10.0.0.1', 'context' => '{"a":1}'];

        return new AuditRecord(...$values);
    }
}
