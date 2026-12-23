import { expect, test, type Page } from '@playwright/test';
import { readFile } from 'node:fs/promises';

import { boot, NARROW, scan } from './gate';

async function enter(page: Page, theme: 'dark' | 'light' = 'dark'): Promise<void> {
  await boot(page, theme);
  await page.locator('#tab-challenge').click();
  await expect(page.locator('#student-code')).toBeVisible({ timeout: 180_000 });
}

async function select(page: Page, id: string): Promise<void> {
  await page.locator('#student-exercise').selectOption(id);
}

async function loadWorked(page: Page): Promise<void> {
  const disclosure = page.locator('#student-worked');
  if ((await disclosure.getAttribute('open')) === null) await disclosure.locator('summary').click();
  await page.locator('#student-load-worked').click();
}

async function runBatch(page: Page, trials = 10): Promise<number> {
  await page.locator('#student-trials').fill(String(trials));
  await page.locator('#student-run').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', { timeout: 180_000 });
  await expect(page.locator('#student-completed')).toHaveText(String(trials));
  return Number(await page.locator('#student-wins').textContent());
}

test.describe('Python Challenge', () => {
  test.setTimeout(300_000);

  test('standard identity, order, lazy runtime, final tab and legacy links remain exact', async ({ page }) => {
    const pythonRequests: string[] = [];
    page.on('request', (request) => { if (request.url().includes('/pyodide/')) pythonRequests.push(request.url()); });
    await page.goto('.');
    await expect(page.locator('html')).toHaveAttribute('data-app-ready', 'true');
    await expect(page.locator('.hero + .challenge-callout a')).toHaveText('🎯 Challenge — write your own attack in Python and measure it →');
    await expect(page.locator('[role="tab"]')).toHaveCount(6);
    // The strip shows each tab's number; the number is aria-hidden, so the tab is still named "Challenge".
    await expect(page.locator('[role="tab"]').last()).toHaveText('06 Challenge');
    await expect(page.locator('[role="tab"]').last()).toHaveAccessibleName('Challenge');
    expect(pythonRequests).toEqual([]);
    for (const anchor of ['student-adversary', 'attack-challenge', 'challenge']) {
      await page.goto(`./#${anchor}`);
      await expect(page).toHaveURL(/#challenge$/);
      await expect(page.locator('#tab-challenge')).toHaveAttribute('aria-selected', 'true');
      await expect(page.locator('#student-code')).toBeVisible();
    }
    await expect(page.locator('#challenge h2')).toHaveText('Challenge');
    await expect(page.locator('.challenge-kind')).toHaveText('Forge');
    await expect(page.locator('.challenge-level')).toHaveText('Intermediate');
    await expect(page.locator('#challenge')).toHaveAttribute('data-language', 'python');
    await expect(page.locator('input[name="student-language"]')).toHaveCount(0);
    await expect(page.locator('#student-code')).toHaveValue(/^def forge\(oracle\) -> tuple\[bytes, bytes\]:/);
    expect(await page.locator('[data-challenge-part]').evaluateAll((nodes) => nodes.map((node) => (node as HTMLElement).dataset.challengePart))).toEqual([
      'title', 'goal', 'intro', 'reference', 'editor', 'execution', 'results', 'solution', 'share', 'kit',
    ]);
    await expect(page.locator('#student-python-kit a')).toHaveAttribute('href', 'babel-hash-python-kit.zip');
    expect(pythonRequests).toEqual([]);
  });

  test('worked Python forges both prefix modes and the HMAC control holds', async ({ page }) => {
    await enter(page);
    await select(page, 'mac-prefix-known');
    // The starter runs without an error and does not win.
    expect(await runBatch(page)).toBe(0);
    await loadWorked(page);
    // The worked program raises none of the editor's warnings.
    await expect(page.locator('#student-lint')).toBeEmpty();
    expect(await runBatch(page)).toBe(10);
    const download = page.waitForEvent('download');
    await page.locator('#student-export').click();
    const path = await (await download).path();
    if (!path) throw new Error('Export did not create a local download.');
    const report = JSON.parse(await readFile(path, 'utf8'));
    expect(report.counts).toMatchObject({ completed: 10, errors: 0 });
    await select(page, 'mac-prefix');
    await loadWorked(page);
    expect(await runBatch(page)).toBe(10);
    await select(page, 'mac-hmac');
    await loadWorked(page);
    expect(await runBatch(page)).toBe(0);
  });

  test('the callout opens the Challenge with its heading below the sticky header', async ({ page }) => {
    await boot(page, 'dark');
    await page.locator('.challenge-callout a').click();
    await expect(page.locator('#student-code')).toBeVisible({ timeout: 180_000 });
    await expect(page).toHaveURL(/#challenge$/);
    const header = await page.locator('.cl-topbar').boundingBox();
    const height = page.viewportSize()?.height;
    if (!header || !height) throw new Error('The sticky header or the viewport is missing.');
    await expect.poll(async () => {
      const heading = await page.locator('#challenge h2').boundingBox();
      return heading !== null && heading.y >= header.y + header.height && heading.y + heading.height <= height;
    }, { timeout: 10_000 }).toBe(true);
  });

  test('edits retire results, no-op events preserve them, reruns are fresh, and duplicate submissions are ignored', async ({ page }) => {
    await enter(page);
    await select(page, 'mac-prefix-known');
    await loadWorked(page);
    await page.locator('#student-trials').fill('10');
    await page.locator('#student-run').click();
    const first = await page.locator('#student-state').getAttribute('data-run-id');
    await page.locator('#student-run').dispatchEvent('click');
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', { timeout: 180_000 });
    await expect(page.locator('#student-batches-attempted')).toHaveText('1');
    await page.locator('#student-code').dispatchEvent('input');
    await page.locator('#student-trials').dispatchEvent('input');
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete');
    await expect(page.locator('#student-state')).toHaveAttribute('data-run-id', first!);
    await page.locator('#student-run').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', { timeout: 180_000 });
    expect(await page.locator('#student-state').getAttribute('data-run-id')).not.toBe(first);
    await expect(page.locator('#student-batches-attempted')).toHaveText('2');
    await page.locator('#student-code').fill('def forge(oracle) -> tuple[bytes, bytes]:\n    return b"changed", bytes(32)\n');
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'retired');
    await expect(page.locator('#student-state')).toContainText('Run again');
  });

  test('fail-closed errors identify schemas, budgets, exceptions, timeout and oversized sharing', async ({ page }) => {
    await enter(page);
    for (const [source, message] of [
      ['def forge(oracle) -> tuple[bytes, bytes]:\n    return "message", bytes(32)\n', 'tuple[bytes, bytes]'],
      ['def forge(oracle) -> tuple[bytes, bytes]:\n    oracle.verify((b"m", bytes(31)))\n    return b"m", bytes(32)\n', 'exactly 32 bytes'],
      ['def forge(oracle) -> tuple[bytes, bytes]:\n    for i in range(5): oracle.tag(bytes([i + 1]))\n    return b"m", bytes(32)\n', 'at most 4 messages'],
      ['def forge(oracle) -> tuple[bytes, bytes]:\n    for i in range(33): oracle.verify((b"m", bytes(32)))\n    return b"m", bytes(32)\n', 'at most 32 candidates'],
      ['def forge(oracle) -> tuple[bytes, bytes]:\n    oracle.info()\n    return b"m", bytes(32)\n', 'Call info(None).'],
      ['def forge(oracle) -> tuple[bytes, bytes]:\n    t = oracle.tag(b"m")\n    try:\n        oracle.tag(b"")\n    except Exception:\n        pass\n    return b"m!", t\n', 'must have 1 to 256 bytes'],
      ["def forge(oracle) -> tuple[bytes, bytes]:\n    raise ValueError('student boom')\n", 'student boom'],
    ] as const) {
      await page.locator('#student-code').fill(source);
      await page.locator('#student-run').click();
      await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 180_000 });
      await expect(page.locator('#student-state')).toContainText(message);
      await expect(page.locator('#student-completed')).toHaveText('0');
    }
    await page.locator('#student-code').fill('def forge(oracle) -> tuple[bytes, bytes]:\n    while True:\n        pass\n');
    await page.locator('#student-run').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 180_000 });
    await expect(page.locator('#student-state')).toContainText('time limit');
    await page.locator('#student-code').fill('def forge(oracle) -> tuple[bytes, bytes]:\n    return b"fresh", bytes(32)\n');
    await runBatch(page);
    await page.locator('#student-code').fill(`# ${'x'.repeat(9000)}\ndef forge(oracle) -> tuple[bytes, bytes]:\n    return b"fresh", bytes(32)\n`);
    await page.locator('#student-share').click();
    await expect(page.locator('#student-share-status')).toContainText('too long to share as a link');
  });

  test('runtime-load failure names the cause, links the kit, and recovers', async ({ page }) => {
    await page.route('**/pyodide/**', (route) => route.fulfill({ status: 404, body: 'gone' }));
    await enter(page);
    await page.locator('#student-code').fill('def forge(oracle) -> tuple[bytes, bytes]:\n    return b"fresh", bytes(32)\n');
    await page.locator('#student-run').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 60_000 });
    await expect(page.locator('#student-state')).toContainText('Python could not be loaded');
    await expect(page.locator('#student-python-fallback a')).toHaveAttribute('href', 'babel-hash-python-kit.zip');
    await page.unroute('**/pyodide/**');
    await runBatch(page);
  });

  test('Share my solution stores code only in the fragment and never auto-runs it', async ({ page, context }) => {
    await enter(page);
    const source = 'def forge(oracle) -> tuple[bytes, bytes]:\n    return b"fresh", bytes(32)\n';
    await page.locator('#student-code').fill(source);
    await page.locator('#student-share').click();
    const link = await page.locator('#student-share-link').inputValue();
    const url = new URL(link);
    expect(url.search).toBe('');
    expect(url.hash.startsWith('#share=')).toBe(true);
    const second = await context.newPage();
    const requests: string[] = [];
    second.on('request', (request) => requests.push(request.url()));
    await second.goto(link);
    await expect(second.locator('#student-code')).toHaveValue(source);
    await expect(second.locator('#student-share-status')).toContainText('It has not been run');
    await expect(second.locator('#student-attempted')).toHaveText('0');
    expect(requests.some((request) => request.includes('share='))).toBe(false);
    expect(requests.some((request) => request.includes('/pyodide/'))).toBe(false);
  });

  for (const viewport of [{ width: 1280, height: 900 }, NARROW]) {
    test(`Challenge result and reading pass accessibility at ${viewport.width}px`, async ({ page }) => {
      await page.setViewportSize(viewport);
      await enter(page);
      await select(page, 'mac-prefix-known');
      await loadWorked(page);
      await runBatch(page);
      await expect(page.locator('#further-reading')).toBeVisible();
      await scan(page, `Challenge complete and Further reading visible at ${viewport.width}px`);
    });
  }
});
