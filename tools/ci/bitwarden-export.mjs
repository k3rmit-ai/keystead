// Independent implementation of Bitwarden's password-protected export
// (WebCrypto), used by tests/js/bitwarden_export.test.mjs to check
// src/Crypto/PasswordProtectedJson.php against a second code path.
import { Buffer } from 'node:buffer';
import process from 'node:process';
import { TextDecoder, TextEncoder } from 'node:util';

const subtle = globalThis.crypto.subtle;
const enc = new TextEncoder();
const b64 = (bytes) => Buffer.from(bytes).toString('base64');
const unb64 = (text) => new Uint8Array(Buffer.from(text, 'base64'));

async function hmac(keyBytes, data) {
  const key = await subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await subtle.sign('HMAC', key, data));
}

export async function keys(password, salt, iterations) {
  const base = await subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const master = new Uint8Array(await subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: enc.encode(salt), iterations }, base, 256));
  // HKDF-Expand only: T(1) = HMAC(prk, info || 0x01)
  const expand = (info) => hmac(master, new Uint8Array([...enc.encode(info), 1]));
  return { encKey: await expand('enc'), macKey: await expand('mac') };
}

export async function decryptString(encString, { encKey, macKey }) {
  if (!encString.startsWith('2.')) throw new Error('not type 2');
  const [iv, ct, mac] = encString.slice(2).split('|').map(unb64);
  const expected = await hmac(macKey, new Uint8Array([...iv, ...ct]));
  if (b64(expected) !== b64(mac)) throw new Error('MAC mismatch');
  const key = await subtle.importKey('raw', encKey, 'AES-CBC', false, ['decrypt']);
  return new TextDecoder().decode(await subtle.decrypt({ name: 'AES-CBC', iv }, key, ct));
}

export async function encryptString(text, { encKey, macKey }) {
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(16));
  const key = await subtle.importKey('raw', encKey, 'AES-CBC', false, ['encrypt']);
  const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-CBC', iv }, key, enc.encode(text)));
  const mac = await hmac(macKey, new Uint8Array([...iv, ...ct]));
  return `2.${b64(iv)}|${b64(ct)}|${b64(mac)}`;
}

export async function decrypt(document, password) {
  if (document.kdfType !== 0) throw new Error('PBKDF2 only');
  const k = await keys(password, document.salt, document.kdfIterations);
  await decryptString(document.encKeyValidation_DO_NOT_EDIT, k);
  return decryptString(document.data, k);
}

export async function encrypt(plain, password, iterations = 5000) {
  const salt = b64(globalThis.crypto.getRandomValues(new Uint8Array(16)));
  const k = await keys(password, salt, iterations);
  return {
    encrypted: true,
    passwordProtected: true,
    salt,
    kdfType: 0,
    kdfIterations: iterations,
    encKeyValidation_DO_NOT_EDIT: await encryptString(globalThis.crypto.randomUUID(), k),
    data: await encryptString(plain, k),
  };
}

// node tools/ci/bitwarden-export.mjs encrypt|decrypt <file> <password>
if (process.argv[1]?.endsWith('bitwarden-export.mjs')) {
  const { readFileSync } = await import('node:fs');
  const [, , mode, file, password] = process.argv;
  if (mode === 'decrypt') {
    process.stdout.write(await decrypt(JSON.parse(readFileSync(file, 'utf8')), password));
  } else if (mode === 'encrypt') {
    process.stdout.write(JSON.stringify(await encrypt(readFileSync(file, 'utf8'), password), null, 2) + '\n');
  }
}
