// Browser tests (Playwright) against a running Keystead, normally the
// production-mode stack started by tools/browser/run.sh. Every test runs
// once in German and once in English (Accept-Language from the locale).
import { defineConfig, devices } from '@playwright/test';
import { BASE_URL } from './tests/browser/support';

export default defineConfig({
  testDir: 'tests/browser',
  outputDir: 'var/browser/results',
  globalSetup: './tests/browser/global-setup.ts',
  // One worker: the tests share one installation and its TOTP time steps.
  workers: 1,
  fullyParallel: false,
  forbidOnly: !!process.env.CI,
  retries: 0,
  timeout: 120_000,
  expect: { timeout: 10_000 },
  reporter: process.env.CI ? [['list'], ['html', { open: 'never', outputFolder: 'var/browser/report' }]] : 'list',
  use: {
    baseURL: BASE_URL,
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
  },
  projects: [
    { name: 'de', use: { ...devices['Desktop Chrome'], locale: 'de-DE' } },
    { name: 'en', use: { ...devices['Desktop Chrome'], locale: 'en-US' } },
  ],
});
