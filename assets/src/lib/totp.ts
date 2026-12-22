// Time-based one-time passwords (RFC 6238) for TOTP fields of vault items
// (ADR 0031). The seed is an otpauth://totp/ URI or a bare Base32 secret;
// the code is computed with Web Crypto after the audited reveal.

export type TotpAlgorithm = 'SHA-1' | 'SHA-256' | 'SHA-512';

export interface TotpParameters {
  readonly secret: Uint8Array<ArrayBuffer>;
  readonly algorithm: TotpAlgorithm;
  readonly digits: number;
  readonly period: number;
}

const ALGORITHMS: Record<string, TotpAlgorithm> = { SHA1: 'SHA-1', SHA256: 'SHA-256', SHA512: 'SHA-512' };
const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/** Decodes RFC 4648 Base32 (case, spaces, dashes and padding ignored); null when invalid. */
export function base32Decode(value: string): Uint8Array<ArrayBuffer> | null {
  const clean = value.toUpperCase().replace(/[\s-]+/g, '').replace(/=+$/, '');
  if (clean === '' || !/^[A-Z2-7]+$/.test(clean)) {
    return null;
  }
  const bytes: number[] = [];
  let buffer = 0;
  let bits = 0;
  for (const character of clean) {
    buffer = (buffer << 5) | BASE32.indexOf(character);
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((buffer >> bits) & 0xff);
    }
  }

  return new Uint8Array(bytes);
}

/** Reads a TOTP seed; null for anything else (including HOTP URIs). */
export function parseSeed(value: string): TotpParameters | null {
  const trimmed = value.trim();
  if (!/^otpauth:\/\//i.test(trimmed)) {
    const secret = base32Decode(trimmed);

    return secret === null || secret.length < 10 ? null : { secret, algorithm: 'SHA-1', digits: 6, period: 30 };
  }
  let url: URL;
  try {
    url = new URL(trimmed);
  } catch {
    return null;
  }
  if (url.host.toLowerCase() !== 'totp') {
    return null;
  }
  const secret = base32Decode(url.searchParams.get('secret') ?? '');
  const algorithm = ALGORITHMS[(url.searchParams.get('algorithm') ?? 'SHA1').toUpperCase()];
  const digits = Number(url.searchParams.get('digits') ?? '6');
  const period = Number(url.searchParams.get('period') ?? '30');
  if (secret === null || secret.length < 10 || algorithm === undefined || !Number.isInteger(digits) || digits < 6 || digits > 8
    || !Number.isInteger(period) || period < 15 || period > 120) {
    return null;
  }

  return { secret, algorithm, digits, period };
}

/** The time step for a time in seconds. */
export function counter(parameters: TotpParameters, seconds: number): number {
  return Math.floor(seconds / parameters.period);
}

/** Seconds until the current code expires. */
export function remaining(parameters: TotpParameters, seconds: number): number {
  return parameters.period - (Math.floor(seconds) % parameters.period);
}

/** The code for a time in seconds. */
export async function code(parameters: TotpParameters, seconds: number, subtle: SubtleCrypto): Promise<string> {
  const message = new ArrayBuffer(8);
  const view = new DataView(message);
  const step = counter(parameters, seconds);
  view.setUint32(0, Math.floor(step / 0x100000000));
  view.setUint32(4, step >>> 0);
  const key = await subtle.importKey('raw', parameters.secret, { name: 'HMAC', hash: parameters.algorithm }, false, ['sign']);
  const mac = new Uint8Array(await subtle.sign('HMAC', key, message));
  const offset = (mac[mac.length - 1] ?? 0) & 0x0f;
  const binary = (((mac[offset] ?? 0) & 0x7f) << 24) | ((mac[offset + 1] ?? 0) << 16) | ((mac[offset + 2] ?? 0) << 8) | (mac[offset + 3] ?? 0);

  return String(binary % 10 ** parameters.digits).padStart(parameters.digits, '0');
}
