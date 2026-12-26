// WCAG 2.1 AA checks beyond axe for every page of every role (ADR-free;
// see docs/accessibility.md): page structure (2.4.2, 1.3.1, 2.4.6, 3.1.1),
// reflow at 320 CSS pixels (1.4.10), text spacing (1.4.12), keyboard
// operation without traps (2.1.1, 2.1.2) and a visible focus (2.4.7).
import { expect, test, type Page, type TestInfo } from '@playwright/test';
import { checkAccessibility, keepSession, statePath } from './support';

const PAGES = {
  public: ['/', '/login', '/platform/login', '/activate'],
  user: ['/vault', '/vault/generator', '/vault/health', '/vault/shared', '/vault/search?q=mail', '/account/password', '/account/second-factor', '/account/passkeys', '/account/sessions', '/account/export', '/account/language', '/help', '/help/vault', '/help/sharing', '/help/account'],
  admin: ['/settings', '/settings/users', '/settings/users/new', '/settings/groups', '/settings/sign-in', '/settings/data', '/settings/password-policies', '/settings/secure-send', '/settings/directory', '/settings/health', '/settings/audit', '/help/admin'],
  platform: ['/platform/tenants', '/platform/tenants/new', '/platform/audit', '/platform/updates', '/platform/account/password', '/platform/account/language', '/platform/help'],
} as const;

// The text-spacing check injects a style sheet, which Keystead's CSP forbids.
test.use({ bypassCSP: true });

/** Text spacing of WCAG 1.4.12 (the bookmarklet values). */
const TEXT_SPACING = `* { line-height: 1.5 !important; letter-spacing: 0.12em !important; word-spacing: 0.16em !important; }
p { margin-bottom: 2em !important; }`;

async function structure(page: Page, path: string): Promise<void> {
  await expect(page.locator('html'), `${path}: language`).toHaveAttribute('lang', /^(de|en)$/);
  expect((await page.title()).trim(), `${path}: page title`).not.toBe('');
  await expect(page.locator('main'), `${path}: one main landmark`).toHaveCount(1);
  await expect(page.locator('h1'), `${path}: one h1`).toHaveCount(1);
  const levels = await page.locator('h1, h2, h3, h4, h5, h6').evaluateAll((headings) => headings.map((h) => Number(h.tagName.substring(1))));
  for (let i = 1; i < levels.length; i++) {
    expect(levels[i] - levels[i - 1], `${path}: heading levels are not skipped (${levels.join(' ')})`).toBeLessThanOrEqual(1);
  }
}

async function overflow(page: Page): Promise<number> {
  return page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
}

async function reflow(page: Page, path: string): Promise<void> {
  const size = page.viewportSize();
  await page.setViewportSize({ width: 320, height: 800 });
  expect(await overflow(page), `${path}: no horizontal scrolling at 320 px`).toBeLessThanOrEqual(1);
  await page.addStyleTag({ content: TEXT_SPACING });
  expect(await overflow(page), `${path}: no horizontal scrolling with WCAG text spacing`).toBeLessThanOrEqual(1);
  if (size !== null) {
    await page.setViewportSize(size);
  }
}

async function keyboard(page: Page, path: string): Promise<void> {
  await page.locator('body').click({ position: { x: 1, y: 1 } });
  const seen: string[] = [];
  let repeats = 0;
  for (let i = 0; i < 60; i++) {
    await page.keyboard.press('Tab');
    const focus = await page.evaluate(() => {
      const el = document.activeElement;
      if (el === null || el === document.body) {
        return null;
      }
      if (!el.matches(':focus')) {
        // Between the inner fields of a date input Chromium briefly reports it active but not focused.
        return { id: 'transient', visible: true, label: '' };
      }
      const style = getComputedStyle(el);
      const visible = (style.outlineStyle !== 'none' && parseFloat(style.outlineWidth) > 0) || style.boxShadow !== 'none';
      const rect = el.getBoundingClientRect();
      const id = `${el.tagName.toLowerCase()}#${el.id}.${(el.getAttribute('name') ?? '')}|${Math.round(rect.x)},${Math.round(rect.y)}|${(el.textContent ?? '').trim().slice(0, 30)}`;
      return { id, visible, label: el.outerHTML.slice(0, 120) };
    });
    if (focus === null) {
      break; // focus left the page content: the cycle is complete
    }
    if (focus.id === 'transient') {
      continue;
    }
    expect(focus.visible, `${path}: visible focus on ${focus.label}`).toBe(true);
    if (seen.length > 0 && seen[seen.length - 1] === focus.id) {
      repeats++;
      expect(repeats, `${path}: keyboard trap at ${focus.label}`).toBeLessThan(3);
    } else {
      repeats = 0;
    }
    if (seen.includes(focus.id) && seen[0] === focus.id) {
      break; // wrapped around
    }
    seen.push(focus.id);
  }
  expect(seen.length, `${path}: something can be reached with the keyboard`).toBeGreaterThan(0);
}

async function audit(page: Page, testInfo: TestInfo, path: string): Promise<void> {
  const response = await page.goto(path);
  expect(response?.status() ?? 0, `${path}: page loads`).toBeLessThan(400);
  await checkAccessibility(page, testInfo, `wcag ${path}`);
  await structure(page, path);
  await keyboard(page, path);
  await reflow(page, path);
}

test.describe('public pages', () => {
  test.use({ storageState: { cookies: [], origins: [] } });
  for (const path of PAGES.public) {
    test(`WCAG checks ${path}`, async ({ page }, testInfo) => audit(page, testInfo, path));
  }
});

for (const role of ['user', 'admin', 'platform'] as const) {
  test.describe(`${role} pages`, () => {
    test.use({ storageState: statePath(role) });
    keepSession(role);
    for (const path of PAGES[role]) {
      test(`WCAG checks ${path}`, async ({ page }, testInfo) => audit(page, testInfo, path));
    }
  });
}

// A group's page has an id in its path; reach it from the list.
test.describe('admin group page', () => {
  test.use({ storageState: statePath('admin') });
  keepSession('admin');
  test('WCAG checks /settings/groups/{id}', async ({ page }, testInfo) => {
    await page.goto('/settings/groups');
    const href = await page.locator('table.groups tbody a').first().getAttribute('href');
    expect(href, 'a group is listed').toMatch(/^\/settings\/groups\/[0-9a-f-]{36}$/);
    await audit(page, testInfo, href ?? '');
  });

  // A member of that group: the user page then lists the user's groups.
  test('WCAG checks /settings/users/{id} with groups', async ({ page }, testInfo) => {
    await page.goto('/settings/groups');
    await page.locator('table.groups tbody a').first().click();
    const href = await page.locator('table.group-members tbody a').first().getAttribute('href');
    expect(href, 'a member is listed').toMatch(/^\/settings\/users\/[0-9a-f-]{36}$/);
    await audit(page, testInfo, href ?? '');
    await expect(page.locator('table.user-groups tbody tr')).not.toHaveCount(0);
  });
});

// Help icons (WCAG 1.4.13): the explanation appears on hover and on keyboard focus,
// stays while the pointer is on it, and Escape hides it without moving focus.
test.describe('help icons', () => {
  test.use({ storageState: statePath('admin') });
  keepSession('admin');
  test('explanations on hover and focus, dismissed with Escape', async ({ page }) => {
    await page.goto('/settings/sign-in');
    const tip = page.locator('.tip').first();
    const text = tip.locator('[role="tooltip"]');
    const button = tip.locator('button.tip-button');
    await expect(text).toBeHidden();
    await expect(button).toHaveAttribute('aria-describedby', (await text.getAttribute('id')) ?? '');

    await button.hover();
    await expect(text).toBeVisible();
    await text.hover();
    await expect(text).toBeVisible();
    await page.mouse.move(0, 0);
    await expect(text).toBeHidden();

    await button.focus();
    await expect(text).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(text).toBeHidden();
    await expect(button).toBeFocused();
    await page.keyboard.press('Tab');
    await page.keyboard.press('Shift+Tab');
    await expect(text).toBeVisible();

    // The text stays inside the window on a narrow screen.
    await page.setViewportSize({ width: 320, height: 800 });
    await page.locator('.tip').last().locator('button.tip-button').focus();
    const box = await page.locator('.tip').last().locator('[role="tooltip"]').boundingBox();
    expect(box).not.toBeNull();
    expect((box?.x ?? -1)).toBeGreaterThanOrEqual(0);
    expect((box?.x ?? 0) + (box?.width ?? 0)).toBeLessThanOrEqual(320);
  });
});

// Left sidebar layout: skip link (2.4.1) and the menu button that collapses
// the sidebar on narrow screens (2.1.1, 2.4.3, 4.1.2).
for (const role of ['user', 'platform'] as const) {
  test.describe(`${role} sidebar`, () => {
    test.use({ storageState: statePath(role) });
    keepSession(role);
    const start = role === 'user' ? '/vault' : '/platform/tenants';

    test('the skip link is the first stop and moves the focus to the content', async ({ page }) => {
      await page.goto(start);
      await page.keyboard.press('Tab');
      const skip = page.locator('a.skip-link');
      await expect(skip).toBeFocused();
      await expect(skip).toBeInViewport();
      await page.keyboard.press('Enter');
      await expect(page.locator('main#main')).toBeFocused();
    });

    test('on a narrow screen the menu button opens and closes the sidebar', async ({ page }) => {
      await page.setViewportSize({ width: 375, height: 800 });
      await page.goto(start);
      const sidebar = page.locator('#sidebar');
      const toggle = page.locator('button.menu-toggle');
      await expect(sidebar).toBeHidden();
      await expect(toggle).toBeVisible();
      await expect(toggle).toHaveAttribute('aria-expanded', 'false');
      await toggle.focus();
      await page.keyboard.press('Enter');
      await expect(sidebar).toBeVisible();
      await expect(toggle).toHaveAttribute('aria-expanded', 'true');
      await expect(sidebar.locator('a[href]').first()).toBeFocused();
      await page.keyboard.press('Escape');
      await expect(sidebar).toBeHidden();
      await expect(toggle).toHaveAttribute('aria-expanded', 'false');
      await expect(toggle).toBeFocused();
    });

    test('on a wide screen the sidebar is always shown and the menu button is not', async ({ page }) => {
      await page.setViewportSize({ width: 1280, height: 800 });
      await page.goto(start);
      await expect(page.locator('#sidebar')).toBeVisible();
      await expect(page.locator('button.menu-toggle')).toBeHidden();
    });
  });
}
