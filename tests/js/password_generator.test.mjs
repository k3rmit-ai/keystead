// Tests of the password generator (compiled module in assets/build/lib).
// Run with: npm test
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import {
  DEFAULT_OPTIONS,
  MAX_LENGTH,
  MIN_LENGTH,
  characterSets,
  clampLength,
  entropyBits,
  generate,
  randomInt,
} from '../../assets/build/lib/password_generator.js';

const random = (array) => webcrypto.getRandomValues(array);
const options = (overrides = {}) => ({ ...DEFAULT_OPTIONS, ...overrides });

test('length is clamped to the supported range', () => {
  assert.equal(clampLength(3), MIN_LENGTH);
  assert.equal(clampLength(1000), MAX_LENGTH);
  assert.equal(clampLength(20.7), 20);
  assert.equal(clampLength(Number.NaN), DEFAULT_OPTIONS.length);
  assert.equal(generate(options({ length: 4 }), random).length, MIN_LENGTH);
  assert.equal(generate(options({ length: 500 }), random).length, MAX_LENGTH);
});

test('every selected class appears, unselected ones never do', () => {
  for (let i = 0; i < 500; i++) {
    const password = generate(options({ length: 8, symbols: false }), random);
    assert.match(password, /[a-z]/);
    assert.match(password, /[A-Z]/);
    assert.match(password, /[0-9]/);
    assert.match(password, /^[a-zA-Z0-9]{8}$/);
  }
  assert.match(generate(options({ lower: false, upper: false, symbols: false }), random), /^[0-9]{20}$/);
});

test('ambiguous characters can be left out', () => {
  const all = characterSets(options({ avoidAmbiguous: true })).join('');
  for (const c of 'Il1O0o') {
    assert.ok(!all.includes(c), `${c} should be excluded`);
  }
  for (let i = 0; i < 200; i++) {
    assert.doesNotMatch(generate(options({ length: 64, avoidAmbiguous: true }), random), /[Il1O0o]/);
  }
});

test('no class selected is refused', () => {
  assert.throws(() => generate(options({ lower: false, upper: false, digits: false, symbols: false }), random), RangeError);
});

test('randomInt rejects biased values and stays in range', () => {
  // For max = 3 the limit is 2^32 - 1 (2^32 mod 3 = 1): 2^32 - 1 is
  // rejected, then 7 gives 7 mod 3 = 1.
  const values = [2 ** 32 - 1, 7];
  const scripted = (array) => {
    array[0] = values.shift();
    return array;
  };
  assert.equal(randomInt(3, scripted), 1);
  assert.equal(values.length, 0);
  assert.throws(() => randomInt(0, random), RangeError);
  assert.throws(() => randomInt(2 ** 32 + 1, random), RangeError);
});

test('characters are roughly uniform', () => {
  const counts = new Map();
  const draws = 200;
  for (let i = 0; i < draws; i++) {
    for (const c of generate(options({ length: 100, upper: false, digits: false, symbols: false }), random)) {
      counts.set(c, (counts.get(c) ?? 0) + 1);
    }
  }
  assert.equal(counts.size, 26);
  const expected = (draws * 100) / 26;
  for (const [c, n] of counts) {
    assert.ok(Math.abs(n - expected) < expected * 0.15, `${c}: ${n} vs ${expected}`);
  }
});

test('passwords differ and entropy is reported', () => {
  const seen = new Set();
  for (let i = 0; i < 1000; i++) {
    seen.add(generate(DEFAULT_OPTIONS, random));
  }
  assert.equal(seen.size, 1000);
  // 20 characters from 26 + 26 + 10 + 20 = 82 symbols
  assert.equal(entropyBits(DEFAULT_OPTIONS), Math.floor(20 * Math.log2(82)));
  assert.equal(entropyBits(options({ lower: false, upper: false, digits: false, symbols: false })), 0);
});
