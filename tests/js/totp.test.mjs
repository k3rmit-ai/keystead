// Tests of the TOTP code (compiled module in assets/build/lib) against the
// test vectors of RFC 6238, appendix B. Run with: npm test
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { TextEncoder } from 'node:util';
import { base32Decode, code, parseSeed, remaining } from '../../assets/build/lib/totp.js';

const ascii = (text) => new TextEncoder().encode(text);
const vectors = [
  [59, '94287082', '46119246', '90693936'],
  [1111111109, '07081804', '68084774', '25091201'],
  [1111111111, '14050471', '67062674', '99943326'],
  [1234567890, '89005924', '91819424', '93441116'],
  [2000000000, '69279037', '90698825', '38618901'],
  [20000000000, '65353130', '77737706', '47863826'],
];
const keys = {
  'SHA-1': ascii('12345678901234567890'),
  'SHA-256': ascii('12345678901234567890123456789012'),
  'SHA-512': ascii('1234567890123456789012345678901234567890123456789012345678901234'),
};

test('RFC 6238 test vectors for SHA-1, SHA-256 and SHA-512', async () => {
  for (const [time, sha1, sha256, sha512] of vectors) {
    for (const [algorithm, expected] of [['SHA-1', sha1], ['SHA-256', sha256], ['SHA-512', sha512]]) {
      const parameters = { secret: keys[algorithm], algorithm, digits: 8, period: 30 };
      assert.equal(await code(parameters, time, webcrypto.subtle), expected, `${algorithm} at ${time}`);
    }
  }
});

test('Base32 decoding ignores case, spaces and padding and refuses other characters', () => {
  assert.deepEqual(base32Decode('GEZDGNBVGY3TQOJQ'), ascii('1234567890'));
  assert.deepEqual(base32Decode('gezd gnbv gy3t qojq'), ascii('1234567890'));
  assert.deepEqual(base32Decode('MZXW6==='), ascii('foo'));
  assert.equal(base32Decode('GEZD1'), null);
  assert.equal(base32Decode(''), null);
});

test('seeds: otpauth URIs and bare secrets; HOTP and bad parameters are refused', async () => {
  const uri = parseSeed('otpauth://totp/Example:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example&algorithm=SHA1&digits=8&period=30');
  assert.ok(uri);
  assert.equal(uri.digits, 8);
  assert.equal(await code(uri, 59, webcrypto.subtle), '94287082');
  const bare = parseSeed('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
  assert.equal(bare?.digits, 6);
  assert.equal(await code(bare, 59, webcrypto.subtle), '287082');
  assert.equal(parseSeed('otpauth://hotp/x?secret=GEZDGNBVGY3TQOJQ&counter=1'), null);
  assert.equal(parseSeed('otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ&digits=4'), null);
  assert.equal(parseSeed('otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ&algorithm=MD5'), null);
  assert.equal(parseSeed('otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ&period=5'), null);
  assert.equal(parseSeed('not a seed'), null);
});

test('remaining seconds count down within the period', () => {
  const parameters = { secret: keys['SHA-1'], algorithm: 'SHA-1', digits: 6, period: 30 };
  assert.equal(remaining(parameters, 0), 30);
  assert.equal(remaining(parameters, 29.9), 1);
  assert.equal(remaining(parameters, 31), 29);
});
