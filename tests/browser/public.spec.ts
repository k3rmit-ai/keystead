// Pages before sign-in: language, a failed sign-in, accessibility.
import { expect, test } from '@playwright/test';
import { checkAccessibility, expectLanguage, language } from './support';

const TEXT = {
  de: { heading: 'Anmelden', failed: 'Die Anmeldung ist fehlgeschlagen' },
  en: { heading: 'Sign in', failed: 'Sign-in failed' },
};

test('sign-in page in the browser language, and a refused password', async ({ page }, testInfo) => {
  const lang = language(testInfo);
  await page.goto('/login');
  await expectLanguage(page, lang);
  await expect(page.locator('h1')).toHaveText(TEXT[lang].heading);
  await checkAccessibility(page, testInfo, 'login');

  await page.locator('#username').fill('ACME\\alice');
  await page.locator('#password').fill('certainly not the password');
  await page.locator('main form button[type="submit"]').first().click();
  await expect(page.locator('[role="alert"]')).toContainText(TEXT[lang].failed);
  await checkAccessibility(page, testInfo, 'login error');
});

test('activation and platform sign-in pages', async ({ page }, testInfo) => {
  await page.goto('/activate');
  await expectLanguage(page, language(testInfo));
  await checkAccessibility(page, testInfo, 'activate');
  await page.goto('/platform/login');
  await checkAccessibility(page, testInfo, 'platform login');
});

test('security headers', async ({ request }) => {
  const response = await request.get('/login');
  const headers = response.headers();
  expect(headers['content-security-policy']).toContain("frame-ancestors 'none'");
  expect(headers['content-security-policy']).toContain("object-src 'none'");
  expect(headers['content-security-policy']).toMatch(/script-src 'self' 'nonce-/);
  expect(headers['x-frame-options']).toBe('DENY');
  expect(headers['x-content-type-options']).toBe('nosniff');
});

test('session cookie in production', async ({ page, context }) => {
  await page.goto('/login');
  const cookie = (await context.cookies()).find((c) => c.name.endsWith('keystead_session'));
  expect(cookie?.name).toBe('__Host-keystead_session');
  expect(cookie?.secure).toBe(true);
  expect(cookie?.httpOnly).toBe(true);
  expect(cookie?.sameSite).toBe('Lax');
  expect(cookie?.path).toBe('/');
});
