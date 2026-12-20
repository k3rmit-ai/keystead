<?php

declare(strict_types=1);

namespace Keystead\Tests\Unit\Access;

use Keystead\Access\AclEntry;
use Keystead\Access\AclPath;
use Keystead\Access\AclResolver;
use Keystead\Access\Permission;
use Keystead\Access\Subject;
use Keystead\Identity\Principal\PrincipalType;
use Keystead\Tenancy\Domain\TenantId;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

#[CoversClass(AclResolver::class)]
#[CoversClass(Permission::class)]
final class AclResolverTest extends TestCase
{
    private const string TENANT = '0193f3c4-0000-7000-8000-000000000001';
    private const string OTHER_TENANT = '0193f3c4-0000-7000-8000-000000000002';

    /**
     * @param list<list<array{string, string, Permission}>> $levels
     * @param list<string>                                  $groups
     */
    #[DataProvider('decisions')]
    public function testDecisionTable(array $levels, array $groups, Permission $expected, bool $readOnly = false, bool $admin = false, ?string $owner = null, bool $active = true, string $tenant = self::TENANT): void
    {
        $subject = new Subject(TenantId::fromString($tenant), 'alice', $groups, $active, $readOnly, $admin);
        self::assertSame($expected, AclResolver::resolve($subject, self::path($levels, $owner)));
    }

    /**
     * @return iterable<string, array<mixed>>
     */
    public static function decisions(): iterable
    {
        $r = Permission::Read;
        $w = Permission::Write;
        $m = Permission::Manage;
        $deny = Permission::None;

        yield 'no entries' => [[[], [], []], ['g1'], $deny];
        yield 'folder grant inherited by item' => [[[], [['g', 'g1', $w]]], ['g1'], $w];
        yield 'ancestor grant inherited' => [[[], [], [['u', 'alice', $r]]], [], $r];
        yield 'item entry beats folder entry' => [[[['g', 'g1', $r]], [['g', 'g1', $m]]], ['g1'], $r];
        yield 'nearest folder beats ancestor' => [[[], [['g', 'g2', $r]], [['u', 'alice', $m]]], ['g2'], $r];
        yield 'entries of others do not count as a level' => [[[['g', 'gx', $m]], [['g', 'g1', $w]]], ['g1'], $w];
        yield 'user beats group on the same level' => [[[['g', 'g1', $m], ['u', 'alice', $r]]], ['g1'], $r];
        yield 'user deny beats group allow' => [[[['g', 'g1', $m], ['u', 'alice', $deny]]], ['g1'], $deny];
        yield 'user allow beats group deny' => [[[['g', 'g1', $deny], ['u', 'alice', $w]]], ['g1'], $w];
        yield 'group deny beats group allow' => [[[['g', 'g1', $m], ['g', 'g2', $deny]]], ['g1', 'g2'], $deny];
        yield 'highest of several group grants' => [[[['g', 'g1', $r], ['g', 'g2', $w]]], ['g1', 'g2'], $w];
        yield 'deny on item stops an inherited grant' => [[[['g', 'g1', $deny]], [['u', 'alice', $m]]], ['g1'], $deny];
        yield 'grant on item overrides inherited deny' => [[[['g', 'g1', $r]], [['g', 'g2', $deny]]], ['g1', 'g2'], $r];
        yield 'read-only caps write' => [[[['u', 'alice', $m]]], [], $r, true];
        yield 'read-only keeps deny' => [[[['u', 'alice', $deny]]], [], $deny, true];
        yield 'admin visibility gives read' => [[[]], [], $r, false, true];
        yield 'admin visibility does not lower a grant' => [[[['u', 'alice', $m]]], [], $m, false, true];
        yield 'admin visibility overrides deny' => [[[['u', 'alice', $deny]]], [], $r, false, true];
        yield 'personal owner manages' => [[[]], [], $m, false, false, 'alice'];
        yield 'personal tree of someone else' => [[[['u', 'alice', $m]]], [], $deny, false, false, 'bob'];
        yield 'admin visibility includes personal trees' => [[[]], [], $r, false, true, 'bob'];
        yield 'read-only owner reads own tree' => [[[]], [], $r, true, false, 'alice'];
        yield 'disabled user' => [[[['u', 'alice', $m]]], [], $deny, false, true, null, false];
        yield 'other tenant' => [[[['u', 'alice', $m]]], [], $deny, false, true, null, true, self::OTHER_TENANT];
    }

    /**
     * Random trees and memberships against a deliberately naive reference.
     */
    public function testAgreesWithTheReferenceImplementation(): void
    {
        $random = new \Random\Randomizer(new \Random\Engine\Xoshiro256StarStar(20261220));
        $levels = Permission::cases();
        $groups = ['g1', 'g2', 'g3', 'g4'];
        for ($run = 0; $run < 5000; ++$run) {
            $depth = $random->getInt(1, 6);
            $path = [];
            for ($d = 0; $d < $depth; ++$d) {
                $entries = [];
                $seen = [];
                for ($e = $random->getInt(0, 3); $e > 0; --$e) {
                    $isUser = 0 === $random->getInt(0, 3);
                    $id = $isUser ? (1 === $random->getInt(0, 1) ? 'alice' : 'bob') : $groups[$random->getInt(0, 3)];
                    if (isset($seen[$id])) {
                        continue; // one entry per principal per level
                    }
                    $seen[$id] = true;
                    $entries[] = [$isUser ? 'u' : 'g', $id, $levels[$random->getInt(0, 3)]];
                }
                $path[] = $entries;
            }
            $memberOf = array_values(array_filter($groups, static fn (): bool => 1 === $random->getInt(0, 1)));
            $readOnly = 0 === $random->getInt(0, 4);
            $admin = 0 === $random->getInt(0, 6);
            $owner = match ($random->getInt(0, 5)) {
                0 => 'alice',
                1 => 'bob',
                default => null,
            };

            $subject = new Subject(TenantId::fromString(self::TENANT), 'alice', $memberOf, true, $readOnly, $admin);
            self::assertSame(
                self::reference($path, $memberOf, $readOnly, $admin, $owner),
                AclResolver::resolve($subject, self::path($path, $owner)),
                \sprintf('run %d: %s', $run, json_encode([$path, $memberOf, $readOnly, $admin, $owner])),
            );
        }
    }

    /**
     * Reference: collect every applicable entry with its distance, keep the
     * nearest distance, then apply the precedence rules literally.
     *
     * @param list<list<array{string, string, Permission}>> $path
     * @param list<string>                                  $memberOf
     */
    private static function reference(array $path, array $memberOf, bool $readOnly, bool $admin, ?string $owner): Permission
    {
        $rank = ['none' => 0, 'read' => 1, 'write' => 2, 'manage' => 3];
        if (null !== $owner) {
            $result = 'alice' === $owner ? 'manage' : 'none';
        } else {
            $applicable = [];
            foreach ($path as $distance => $entries) {
                foreach ($entries as [$kind, $id, $level]) {
                    if (('u' === $kind && 'alice' === $id) || ('g' === $kind && \in_array($id, $memberOf, true))) {
                        $applicable[] = ['distance' => $distance, 'kind' => $kind, 'level' => $level->value];
                    }
                }
            }
            $result = 'none';
            if ([] !== $applicable) {
                $nearest = min(array_column($applicable, 'distance'));
                $atNearest = array_filter($applicable, static fn (array $a): bool => $a['distance'] === $nearest);
                $user = array_values(array_filter($atNearest, static fn (array $a): bool => 'u' === $a['kind']));
                if ([] !== $user) {
                    $result = $user[0]['level'];
                } else {
                    $groupLevels = array_column($atNearest, 'level');
                    if (\in_array('none', $groupLevels, true)) {
                        $result = 'none';
                    } else {
                        usort($groupLevels, static fn (string $a, string $b): int => $rank[$b] <=> $rank[$a]);
                        $result = $groupLevels[0] ?? 'none';
                    }
                }
            }
        }
        if ($admin && $rank[$result] < 1) {
            $result = 'read';
        }
        if ($readOnly && $rank[$result] > 1) {
            $result = 'read';
        }

        return Permission::from($result);
    }

    /**
     * @param list<list<array{string, string, Permission}>> $levels
     */
    private static function path(array $levels, ?string $owner = null): AclPath
    {
        return new AclPath(
            TenantId::fromString(self::TENANT),
            $owner,
            array_map(
                static fn (array $entries): array => array_map(
                    static fn (array $e): AclEntry => new AclEntry('u' === $e[0] ? PrincipalType::User : PrincipalType::Group, $e[1], $e[2]),
                    $entries,
                ),
                $levels,
            ),
        );
    }
}
