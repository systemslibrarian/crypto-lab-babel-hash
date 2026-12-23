import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const kit = fileURLToPath(new URL('../../python/', import.meta.url));

describe('take-home Python kit', () => {
  it('passes its own tests: same rules as the page, and the game stays out of the program process', () => {
    const run = spawnSync(process.env.PYTHON ?? 'python3', ['-m', 'unittest', 'discover', '-s', 'tests'], {
      cwd: kit,
      encoding: 'utf8',
      timeout: 120_000,
      env: { ...process.env, PYTHONDONTWRITEBYTECODE: '1' },
    });
    if (run.error) throw run.error;
    if (run.status !== 0) throw new Error(`The kit tests failed:\n${run.stderr.slice(-4000)}`);
    expect(/^OK$/m.test(run.stderr)).toBe(true);
  }, 150_000);

  it('gives the program the same byte helpers as the page', () => {
    const page = readFileSync(new URL('../../node_modules/crypto-lab-hidden-bit/python/labkit/helpers.py', import.meta.url), 'utf8');
    expect(readFileSync(new URL('../../python/labkit/helpers.py', import.meta.url), 'utf8')).toBe(page);
  });
});
