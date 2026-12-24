// Tests of the Secure Send encryption (compiled module in assets/build/lib,
// ADR 0038). Run with: npm test
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { MAX_TEXT_BYTES, access, open, seal, textBytes } from '../../assets/build/lib/secure_send.js';

const subtle = webcrypto.subtle;

test('sealed text opens with the link key', async () => {
  const sealed = await seal('Wi-Fi: Grüne Wiese 42 🔑', '', webcrypto);
  assert.match(sealed.key, /^[A-Za-z0-9_-]{43}$/);
  assert.match(sealed.salt, /^[A-Za-z0-9_-]{22}$/);
  assert.match(sealed.access, /^[A-Za-z0-9_-]{43}$/);
  assert.equal(await open(sealed.key, sealed.salt, '', sealed.payload, subtle), 'Wi-Fi: Grüne Wiese 42 🔑');
  assert.equal(await access(sealed.key, sealed.salt, '', subtle), sealed.access);
});

test('with a password, key and password are both needed', async () => {
  const sealed = await seal('secret', 'correct horse', webcrypto);
  assert.equal(await open(sealed.key, sealed.salt, 'correct horse', sealed.payload, subtle), 'secret');
  assert.equal(await access(sealed.key, sealed.salt, 'correct horse', subtle), sealed.access);
  assert.notEqual(await access(sealed.key, sealed.salt, 'wrong', subtle), sealed.access);
  assert.notEqual(await access(sealed.key, sealed.salt, '', subtle), sealed.access);
  await assert.rejects(open(sealed.key, sealed.salt, 'wrong', sealed.payload, subtle));
});

test('another key, a changed payload or another format fail', async () => {
  const sealed = await seal('secret', '', webcrypto);
  const other = await seal('secret', '', webcrypto);
  await assert.rejects(open(other.key, sealed.salt, '', sealed.payload, subtle));
  // A character in the middle: all its bits count (the last one may carry only padding bits).
  const middle = Math.floor(sealed.payload.length / 2);
  const changed = sealed.payload[middle] === 'A' ? 'B' : 'A';
  await assert.rejects(open(sealed.key, sealed.salt, '', sealed.payload.slice(0, middle) + changed + sealed.payload.slice(middle + 1), subtle));
  await assert.rejects(open(sealed.key, sealed.salt, '', 'Ag' + sealed.payload.slice(2), subtle), /unknown format/);
  assert.notEqual(sealed.payload, other.payload, 'random key, salt and nonce');
});

test('the text is limited to 64 KiB', async () => {
  assert.equal(textBytes('ä'), 2);
  await seal('x'.repeat(MAX_TEXT_BYTES), '', webcrypto);
  await assert.rejects(seal('x'.repeat(MAX_TEXT_BYTES + 1), '', webcrypto), RangeError);
});
