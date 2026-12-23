// screen-on-failure.mjs: when a test that used `page` fails, attach the whole page's accessibility tree as "screen",
// which failure-pages.mjs prints under "Screen at failure". (Playwright's own error context covers only the failing
// element.) Copy next to the reporter, then in the project's shared test file:
//
//   import { test as base, expect } from '@playwright/test';
//   import { withScreenOnFailure } from './reporters/screen-on-failure.mjs';
//   export const test = withScreenOnFailure(base);
//
// It wraps the `page` fixture, so tests that never open a page (API checks) do not start a browser.
export function withScreenOnFailure(base) {
  return base.extend({
    page: async ({ page }, use, testInfo) => {
      await use(page);
      if (testInfo.status === testInfo.expectedStatus || page.isClosed() || page.url() === 'about:blank') return;
      const tree = await page.locator('body').ariaSnapshot({ timeout: 5_000 }).catch(() => null);
      if (tree) await testInfo.attach('screen', { body: `URL: ${page.url()}\n${tree}`, contentType: 'text/plain' });
    },
  });
}
