/**
 * Random passwords from the browser's CSPRNG (crypto.getRandomValues).
 *
 * Every character is drawn uniformly (rejection sampling, no modulo bias);
 * each selected character class appears at least once, and the result is
 * shuffled (Fisher–Yates) so that those guaranteed characters do not sit
 * at fixed positions.
 */
export const MIN_LENGTH = 8;
export const MAX_LENGTH = 128;
export const DEFAULT_OPTIONS = {
    length: 20,
    lower: true,
    upper: true,
    digits: true,
    symbols: true,
    avoidAmbiguous: false,
};
const CLASSES = {
    lower: 'abcdefghijklmnopqrstuvwxyz',
    upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
    digits: '0123456789',
    symbols: '!#$%&*+-./:;<=>?@^_~',
};
const AMBIGUOUS = new Set('Il1O0o|`\'"');
const browserRandom = (array) => globalThis.crypto.getRandomValues(array);
/**
 * The character sets the options select (empty sets left out).
 */
export function characterSets(options) {
    const sets = [];
    for (const name of ['lower', 'upper', 'digits', 'symbols']) {
        if (!options[name]) {
            continue;
        }
        const set = options.avoidAmbiguous ? [...CLASSES[name]].filter((c) => !AMBIGUOUS.has(c)).join('') : CLASSES[name];
        if (set.length > 0) {
            sets.push(set);
        }
    }
    return sets;
}
export function clampLength(length) {
    if (!Number.isFinite(length)) {
        return DEFAULT_OPTIONS.length;
    }
    return Math.min(MAX_LENGTH, Math.max(MIN_LENGTH, Math.trunc(length)));
}
/**
 * A uniformly distributed integer in [0, max), max ≤ 2^32.
 */
export function randomInt(max, random = browserRandom) {
    if (!Number.isInteger(max) || max < 1 || max > 2 ** 32) {
        throw new RangeError('max must be an integer between 1 and 2^32');
    }
    const limit = 2 ** 32 - (2 ** 32 % max);
    const buffer = new Uint32Array(1);
    for (;;) {
        const value = random(buffer)[0] ?? 0;
        if (value < limit) {
            return value % max;
        }
    }
}
export function generate(options, random = browserRandom) {
    const sets = characterSets(options);
    if (sets.length === 0) {
        throw new RangeError('select at least one character class');
    }
    const length = clampLength(options.length);
    const all = sets.join('');
    const pick = (set) => set[randomInt(set.length, random)] ?? '';
    const chars = sets.map(pick);
    while (chars.length < length) {
        chars.push(pick(all));
    }
    for (let i = chars.length - 1; i > 0; i--) {
        const j = randomInt(i + 1, random);
        [chars[i], chars[j]] = [chars[j] ?? '', chars[i] ?? ''];
    }
    return chars.join('');
}
/**
 * Entropy of the result in bits (length × log2 of the alphabet size; the
 * one-per-class rule lowers it slightly, which this upper bound ignores).
 */
export function entropyBits(options) {
    const size = characterSets(options).join('').length;
    return size === 0 ? 0 : Math.floor(clampLength(options.length) * Math.log2(size));
}
