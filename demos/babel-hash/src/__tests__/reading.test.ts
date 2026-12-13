import { describe, expect, it } from 'vitest';

import { READING_DATA, readingSectionMarkup } from '../reading';

const expected = [
  '10.6028/nist.fips.180-4',
  '10.6028/nist.fips.202',
  '10.1007/978-3-642-01001-9_22',
  '10.1007/s00145-014-9185-x',
] as const;

describe('Further reading data', () => {
  it('pins the verified DOI order and one official no-DOI source', () => {
    expect(Object.values(READING_DATA.papers).flatMap((paper) => 'doi' in paper ? [paper.doi] : [])).toEqual(expected);
    expect(READING_DATA.papers.reduced.url).toBe('https://eprint.iacr.org/2026/1120');
  });

  it('names only real exhibit ids and keeps card prose free of decimal fractions', () => {
    const ids = new Set(['panel-avalanche', 'panel-length', 'panel-hmac', 'reduced-sha2', 'challenge']);
    expect(Object.keys(READING_DATA.exhibits).every((id) => ids.has(id))).toBe(true);
    for (const entries of Object.values(READING_DATA.exhibits)) {
      for (const entry of entries) expect(/\b\d+\.\d+\b/.test(entry.why)).toBe(false);
    }
  });

  it('renders every DOI visibly and marks the official source honestly', () => {
    const markup = readingSectionMarkup();
    for (const doi of expected) {
      expect(markup).toContain(`href="https://doi.org/${doi}"`);
      expect(markup).toContain(`>doi:${doi}</a>`);
    }
    expect(markup).toContain('Official source (no DOI)');
  });
});
