const { randomUUID } = require('node:crypto');
const { test, expect } = require('@playwright/test');

test('compares the same benign text with rule packs OFF then ON', async ({ page }) => {
  await page.goto('/');
  const packs = page.getByRole('switch', { name: 'Rule packs', exact: true });
  const panel = page.locator('#scancompare');
  const compare = panel.getByRole('button', { name: /compare rule packs/i });
  const status = panel.getByRole('status');
  const matches = panel.getByText(/^Matched rules \(\d+\)$/);
  const file = {
    name: 'garden-notes.txt',
    mimeType: 'text/plain',
    buffer: Buffer.from(`Garden notes: water the basil on Saturday. ${randomUUID()}\n`),
  };

  await expect(packs).toHaveAttribute('aria-checked', 'false');
  await page.getByLabel('file to scan', { exact: true }).setInputFiles(file);
  await page.getByRole('button', { name: 'Run scan', exact: true }).click();
  await expect(compare).toBeVisible({ timeout: 60_000 });
  await compare.click();
  await expect(status).toContainText(/no comparable scan/i);
  await expect(matches).toHaveCount(0);

  await packs.click();
  await expect(packs).toHaveAttribute('aria-checked', 'true');
  await page.getByRole('button', { name: 'Scan again', exact: true }).click();
  await expect(status).toBeEmpty();
  await compare.click();
  await expect(status).toContainText(/matched SHA-256.*standard mode.*score \d+ OFF\s*→\s*\d+ ON/i);
  await expect(matches).toHaveText('Matched rules (0)');
  await expect(panel.getByText(/^Findings only with packs ON/)).toBeVisible();
  await expect(panel.getByText(/^Indicators only with packs ON/)).toBeVisible();

  // Keep the rendered result open, but use the real server response for a missing job.
  await page.route(/\/api\/compare\/[^/?]+$/, async (route) => {
    const missing = new URL(`/api/compare/${randomUUID()}`, route.request().url());
    await route.continue({ url: missing.href });
  }, { times: 1 });
  await compare.click();
  await expect(status).toContainText(/no longer available|not found/i);
  await expect(matches).toHaveCount(0);
  await expect(compare).toBeEnabled();
});
