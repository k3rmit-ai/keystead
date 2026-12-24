// Bitwarden password-protected exports written by Keystead (PHP) open with
// an independent WebCrypto implementation of the format, and vice versa
// (the PHP side: tests/Unit/Crypto/PasswordProtectedJsonTest.php).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { URL } from 'node:url';
import { decrypt, encrypt } from '../../tools/ci/bitwarden-export.mjs';

const fixture = (name) => readFileSync(new URL(`../Fixtures/Export/${name}`, import.meta.url), 'utf8');
const password = 'correct horse battery staple';

test('an export written by Keystead decrypts with the independent implementation', async () => {
  const plain = await decrypt(JSON.parse(fixture('protected-from-php.json')), password);
  assert.equal(plain, fixture('plain-from-js.json'));
  assert.equal(JSON.parse(plain).items[0].login.password, 'pa\u00df-\u2603');
});

test('a wrong password or a changed file fails', async () => {
  const document = JSON.parse(fixture('protected-from-php.json'));
  await assert.rejects(decrypt(document, 'wrong password!!'), /MAC mismatch/);
  const changed = { ...document, data: document.data.replace(/\|(.)/, (m, c) => `|${c === 'A' ? 'B' : 'A'}`) };
  await assert.rejects(decrypt(changed, password));
});

test('the independent implementation round-trips', async () => {
  const document = await encrypt('{"items":[]}', password);
  assert.equal(document.kdfType, 0);
  assert.match(document.encKeyValidation_DO_NOT_EDIT, /^2\.[A-Za-z0-9+/=]{24}\|[A-Za-z0-9+/=]+\|[A-Za-z0-9+/=]{44}$/);
  assert.equal(await decrypt(document, password), '{"items":[]}');
});
