// Shared helpers of the browser tests: seeded accounts, TOTP codes that
// respect Keystead's one-use-per-time-step rule, sign-in, and the
// accessibility check (axe) that every test runs on the pages it visits.
import { createHmac } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { expect, test, type Page, type TestInfo } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

export const STATE_DIR = 'var/browser';

/** Also for browser contexts the tests open themselves (they get no baseURL from the config). */
export const BASE_URL = process.env.E2E_BASE_URL ?? 'http://127.0.0.1:8190';

export interface Account {
  username: string;
  password: string;
  setupCode?: string;
}

export interface Accounts {
  platform: Account;
  admin: Account;
  user: Account;
}

export function accounts(): Accounts {
  return JSON.parse(readFileSync(`${STATE_DIR}/accounts.json`, 'utf8')) as Accounts;
}

export function statePath(role: 'platform' | 'admin' | 'user'): string {
  return `${STATE_DIR}/state-${role}.json`;
}

// ---------------------------------------------------------------- TOTP ----

const SECRETS = `${STATE_DIR}/secrets.json`;
const STEPS = `${STATE_DIR}/totp-steps.json`;

function readJson(path: string): Record<string, unknown> {
  return existsSync(path) ? (JSON.parse(readFileSync(path, 'utf8')) as Record<string, unknown>) : {};
}

export function saveSecret(role: string, secret: string): void {
  writeFileSync(SECRETS, JSON.stringify({ ...readJson(SECRETS), [role]: secret }));
}

export function secretOf(role: string): string {
  const secret = readJson(SECRETS)[role];
  if (typeof secret !== 'string') {
    throw new Error(`No TOTP secret for ${role}; did the global setup run?`);
  }
  return secret;
}

function base32(secret: string): Buffer {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = '';
  for (const char of secret.replace(/[\s=]/g, '').toUpperCase()) {
    const value = alphabet.indexOf(char);
    if (value < 0) {
      throw new Error('Invalid base32 secret.');
    }
    bits += value.toString(2).padStart(5, '0');
  }
  const bytes: number[] = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) {
    bytes.push(parseInt(bits.slice(i, i + 8), 2));
  }
  return Buffer.from(bytes);
}

function totpAt(secret: string, step: number): string {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const hash = createHmac('sha1', base32(secret)).update(counter).digest();
  const offset = (hash[hash.length - 1] ?? 0) & 0x0f;
  const value = hash.readUInt32BE(offset) & 0x7fffffff;
  return (value % 1_000_000).toString().padStart(6, '0');
}

/**
 * A code for a time step the account has not used yet: Keystead accepts each
 * step once, so a second code in the same 30 seconds waits for the next one.
 */
export async function freshCode(role: string, secret: string = secretOf(role)): Promise<string> {
  const steps = readJson(STEPS);
  const used = typeof steps[role] === 'number' ? (steps[role] as number) : -1;
  let step = Math.floor(Date.now() / 30_000);
  if (step <= used) {
    step = used + 1;
    await new Promise((resolve) => setTimeout(resolve, step * 30_000 - Date.now() + 1_000));
  }
  writeFileSync(STEPS, JSON.stringify({ ...readJson(STEPS), [role]: step }));
  return totpAt(secret, step);
}

// ------------------------------------------------------------- Sign-in ----

export async function signIn(page: Page, path: '/login' | '/platform/login', account: Account): Promise<void> {
  await page.goto(path);
  await page.locator('#username').fill(account.username);
  await page.locator('#password').fill(account.password);
  await page.locator('main form button[type="submit"]').first().click();
}

/**
 * Sets up two-step verification on the page Keystead redirects to after
 * the first sign-in, and remembers the secret for later codes.
 */
export async function enrolSecondFactor(page: Page, role: string, setupCode: string): Promise<void> {
  await expect(page).toHaveURL(/second-factor/);
  const secret = (await page.locator('code.secret').innerText()).replace(/\s/g, '');
  saveSecret(role, secret);
  await page.locator('#setup_code').fill(setupCode);
  await page.locator('#code').fill(await freshCode(role, secret));
  await page.locator('main form button[type="submit"]').click();
  // The recovery codes are shown once, right after the setup.
  await expect(page.locator('ol.recovery-codes li')).toHaveCount(10);
}

/**
 * Fills the step-up code field if the page asks for one. A page with several
 * such fields shows one shared field instead (step-up controller).
 */
export async function confirmIfAsked(page: Page, role: string, field = 'input[name="code"]'): Promise<void> {
  const input = page.locator(field);
  if ((await input.count()) === 0) {
    return;
  }
  if (await input.first().isVisible()) {
    await input.first().fill(await freshCode(role));
    return;
  }
  const shared = page.locator('#step-up-shared-code');
  if ((await shared.count()) > 0 && (await shared.inputValue()) === '') {
    await shared.fill(await freshCode(role));
  }
}

// ------------------------------------------------------------ Language ----

export type Language = 'de' | 'en';

export function language(testInfo: TestInfo): Language {
  return testInfo.project.name === 'de' ? 'de' : 'en';
}

export async function expectLanguage(page: Page, lang: Language): Promise<void> {
  await expect(page.locator('html')).toHaveAttribute('lang', lang);
}

/** A name unique per run and language, for things the tests create. */
export function unique(testInfo: TestInfo, base: string): string {
  return `${base} ${testInfo.project.name} ${Date.now().toString(36)}`;
}

// ------------------------------------------------------- Accessibility ----

/**
 * Runs axe (WCAG 2.1 A and AA rules) on the current page. Critical and
 * serious violations fail the test (since 1.0); all results are attached
 * to the report.
 */
export async function checkAccessibility(page: Page, testInfo: TestInfo, label: string): Promise<void> {
  // Turbo marks <html aria-busy> while a visit loads: check the settled page.
  await expect(page.locator('html[aria-busy]')).toHaveCount(0);
  const results = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  await testInfo.attach(`axe ${label}`, { body: JSON.stringify(results.violations, null, 2), contentType: 'application/json' });
  for (const violation of results.violations.filter((v) => v.impact === 'moderate' || v.impact === 'minor')) {
    testInfo.annotations.push({ type: `a11y ${violation.impact}`, description: `${label}: ${violation.id} (${violation.nodes.length})` });
  }
  const failing = results.violations.filter((v) => v.impact === 'critical' || v.impact === 'serious');
  expect(failing.map((v) => `${v.impact} ${v.id}: ${v.help} (${v.nodes.map((n) => `${n.target.join(' ')} ${n.html.slice(0, 200)}`).join(', ')})`), `critical or serious accessibility violations on ${label}`).toEqual([]);
}

/**
 * A step-up confirmation renews the session id and ends the old session,
 * so the stored state of a role is written back after each test (the
 * tests run one after another) and the next test continues the session.
 */
export function keepSession(role: string): void {
  test.afterEach(async ({ context }) => {
    await context.storageState({ path: statePath(role) });
  });
}
