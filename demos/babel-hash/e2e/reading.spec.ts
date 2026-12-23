import { expect, test } from '@playwright/test';

const links = [
  ['doi:10.6028/nist.fips.180-4', 'https://doi.org/10.6028/nist.fips.180-4'],
  ['doi:10.6028/nist.fips.202', 'https://doi.org/10.6028/nist.fips.202'],
  ['doi:10.1007/3-540-44750-4_1', 'https://doi.org/10.1007/3-540-44750-4_1'],
  ['doi:10.1007/978-3-642-01001-9_22', 'https://doi.org/10.1007/978-3-642-01001-9_22'],
  ['doi:10.1007/s00145-014-9185-x', 'https://doi.org/10.1007/s00145-014-9185-x'],
  ['doi:10.1145/1455526.1455530', 'https://doi.org/10.1145/1455526.1455530'],
  ['doi:10.1007/978-3-032-25333-0_4', 'https://doi.org/10.1007/978-3-032-25333-0_4'],
  ['Official source (no DOI)', 'https://eprint.iacr.org/2026/1120'],
] as const;

test('Further reading is initially visible outside main in pinned order', async ({ page }) => {
  await page.goto('.');
  await expect(page.locator('html')).toHaveAttribute('data-app-ready', 'true');
  const section = page.locator('#further-reading');
  await expect(section).toBeVisible();
  await expect(section.getByRole('heading', { name: 'Further reading' })).toBeVisible();
  expect(await section.evaluate((node) => node.closest('main'))).toBeNull();
  const rendered = section.locator('li > a');
  await expect(rendered).toHaveCount(links.length);
  await expect(rendered).toHaveText(links.map(([text]) => text));
  for (const [index, [, href]] of links.entries()) await expect(rendered.nth(index)).toHaveAttribute('href', href);
  await page.goto('./#challenge');
  await expect(page.locator('#student-code')).toBeVisible();
  await expect(section).toBeVisible();
});
