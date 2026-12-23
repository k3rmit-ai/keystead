// Secure Send (ADR 0038): the browser encrypts the text; the server only
// stores the ciphertext and a hash of an access value. The link key lives
// in the URL fragment and never reaches the server. Only WebCrypto
// primitives: AES-256-GCM, HKDF-SHA-256 and, with a password,
// PBKDF2-SHA-256.
import { toBase64url, toBuffer } from './webauthn.js';

export const VERSION = 1;
export const KEY_BYTES = 32;
export const SALT_BYTES = 16;
export const NONCE_BYTES = 12;
export const PBKDF2_ITERATIONS = 600_000;
export const MAX_TEXT_BYTES = 65_536;

const encoder = new TextEncoder();
const AAD = encoder.encode('keystead-send-v1');

export interface Sealed {
  /** Link key, base64url: goes into the URL fragment only. */
  key: string;
  /** Random salt, base64url: stored with the send. */
  salt: string;
  /** Access value, base64url: the server stores its SHA-256. */
  access: string;
  /** Nonce and ciphertext, base64url. */
  payload: string;
}

/** HKDF material: the link key, plus the PBKDF2 output of the password if there is one. */
async function material(subtle: SubtleCrypto, key: Uint8Array<ArrayBuffer>, salt: Uint8Array<ArrayBuffer>, password: string): Promise<CryptoKey> {
  let bytes = key;
  if (password !== '') {
    const base = await subtle.importKey('raw', encoder.encode(password), 'PBKDF2', false, ['deriveBits']);
    const stretched = new Uint8Array(await subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: PBKDF2_ITERATIONS }, base, 256));
    bytes = new Uint8Array(key.length + stretched.length);
    bytes.set(key);
    bytes.set(stretched, key.length);
  }

  return subtle.importKey('raw', bytes, 'HKDF', false, ['deriveKey', 'deriveBits']);
}

async function encryptionKey(subtle: SubtleCrypto, base: CryptoKey, salt: Uint8Array<ArrayBuffer>, usage: KeyUsage): Promise<CryptoKey> {
  return subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt, info: encoder.encode('keystead-send-v1 encryption') }, base, { name: 'AES-GCM', length: 256 }, false, [usage]);
}

async function accessValue(subtle: SubtleCrypto, base: CryptoKey, salt: Uint8Array<ArrayBuffer>): Promise<string> {
  return toBase64url(await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info: encoder.encode('keystead-send-v1 access') }, base, 256));
}

function bytes(value: string): Uint8Array<ArrayBuffer> {
  return new Uint8Array(toBuffer(value));
}

export function textBytes(text: string): number {
  return encoder.encode(text).length;
}

export async function seal(text: string, password: string, cryptoImpl: Crypto): Promise<Sealed> {
  if (textBytes(text) > MAX_TEXT_BYTES) {
    throw new RangeError('text too long');
  }
  const subtle = cryptoImpl.subtle;
  const key = cryptoImpl.getRandomValues(new Uint8Array(KEY_BYTES));
  const salt = cryptoImpl.getRandomValues(new Uint8Array(SALT_BYTES));
  const nonce = cryptoImpl.getRandomValues(new Uint8Array(NONCE_BYTES));
  const base = await material(subtle, key, salt, password);
  const ciphertext = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv: nonce, additionalData: AAD }, await encryptionKey(subtle, base, salt, 'encrypt'), encoder.encode(text)));
  const payload = new Uint8Array(1 + nonce.length + ciphertext.length);
  payload[0] = VERSION;
  payload.set(nonce, 1);
  payload.set(ciphertext, 1 + nonce.length);

  return { key: toBase64url(key), salt: toBase64url(salt), access: await accessValue(subtle, base, salt), payload: toBase64url(payload) };
}

/** The access value the recipient shows the server to get the ciphertext. */
export async function access(key: string, salt: string, password: string, subtle: SubtleCrypto): Promise<string> {
  return accessValue(subtle, await material(subtle, bytes(key), bytes(salt), password), bytes(salt));
}

/** Decrypts; throws when key, password or payload do not fit. */
export async function open(key: string, salt: string, password: string, payload: string, subtle: SubtleCrypto): Promise<string> {
  const data = bytes(payload);
  if (data.length < 1 + NONCE_BYTES + 16 || data[0] !== VERSION) {
    throw new Error('unknown format');
  }
  const base = await material(subtle, bytes(key), bytes(salt), password);
  const plain = await subtle.decrypt({ name: 'AES-GCM', iv: data.slice(1, 1 + NONCE_BYTES), additionalData: AAD }, await encryptionKey(subtle, base, bytes(salt), 'decrypt'), data.slice(1 + NONCE_BYTES));

  return new TextDecoder('utf-8', { fatal: true }).decode(plain);
}
