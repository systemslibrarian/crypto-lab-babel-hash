import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

import { READING_LIST, withReading } from '../reading';

const expected = [
  '10.6028/nist.fips.180-4',
  '10.6028/nist.fips.202',
  '10.1007/3-540-44750-4_1',
  '10.1007/978-3-642-01001-9_22',
  '10.1007/s00145-014-9185-x',
  '10.1145/1455526.1455530',
  '10.1007/978-3-032-25333-0_4',
] as const;

/** The exhibits the reading notes name, with the element id of each on the page. */
const EXHIBIT_IDS: Readonly<Record<string, string>> = {
  'Exhibit 1 — avalanche and constructions': 'panel-avalanche',
  'Exhibit 2 — length extension': 'panel-length',
  'Exhibit 3 — HMAC control': 'panel-hmac',
  'Reduced-step SHA-2 research': 'reduced-sha2',
  Challenge: 'challenge',
};

const app = new URL('../../', import.meta.url);
const page = readFileSync(new URL('index.html', app), 'utf8');
const readme = readFileSync(new URL('README.md', app), 'utf8');

describe('Further reading data', () => {
  it('pins the verified DOI order and one official no-DOI source', () => {
    expect(READING_LIST.flatMap((record) => record.doi ? [record.doi] : [])).toEqual(expected);
    expect(READING_LIST).toHaveLength(expected.length + 1);
    expect(READING_LIST.at(-1)).toMatchObject({ doi: null, officialSource: 'https://eprint.iacr.org/2026/1120' });
    expect(READING_LIST.map((record) => record.catalogId)).toEqual(['CL18621', 'CL18620', 'CL14480', 'EP2009-0177', 'EP2006-0043', 'CL12008', 'CL5806', 'CL5581']);
    expect(READING_LIST.map((record) => record.checkedUtc)).toEqual(['2026-12-13', '2026-12-13', '2026-12-23', '2026-12-13', '2026-12-13', '2026-12-23', '2026-12-23', '2026-12-13']);
  });

  it('names only real exhibit ids and keeps card prose free of decimal fractions', () => {
    // boot.test.ts checks that the page renders an element with each of these ids.
    const named = READING_LIST.flatMap((record) => {
      const labels = record.label.split(', ');
      for (const label of labels) expect(record.note).toContain(`${label}: `);
      return labels;
    });
    expect([...new Set(named)].sort()).toEqual(Object.keys(EXHIBIT_IDS).sort());
    for (const record of READING_LIST) expect(/\b\d+\.\d+\b/.test(record.note)).toBe(false);
  });

  it('gives the Challenge card its three notes and links from the same list, word for word', () => {
    const card = withReading('challenge', { construction: 'c', game: 'g', budget: 'b', predict: 'p' });
    expect(card.notes).toEqual([
      'Read: National Institute of Standards and Technology (US), “Secure hash standard,” Federal Information Processing Standards Publication 180-4, 2015. Defines the SHA-256 padding and the hash value, which is the final hash state. The forgery in this Challenge continues from that state.',
      'Read: Yevgeniy Dodis, Thomas Ristenpart and Thomas Shrimpton, “Salvaging Merkle-Damgård for Practical Applications,” Lecture Notes in Computer Science, 2009, pp. 371–388. Discusses the secret-prefix construction, hash(secret || message), that the two SHA-256 games use.',
      'Read: Mihir Bellare, “New Proofs for NMAC and HMAC: Security without Collision Resistance,” Journal of Cryptology, 28(4), 2015, pp. 844–878. Gives the security result for HMAC that makes it the control here. A run with no wins shows only that this program fails; it is not a proof.',
    ]);
    expect(card.links).toEqual([
      { href: 'https://doi.org/10.6028/nist.fips.180-4', label: 'NIST FIPS 180-4 (2015), via its DOI' },
      { href: 'https://doi.org/10.1007/978-3-642-01001-9_22', label: 'Dodis, Ristenpart and Shrimpton (2009), via its DOI' },
      { href: 'https://doi.org/10.1007/s00145-014-9185-x', label: 'Bellare (2015), via its DOI' },
    ]);
  });

  it('renders every DOI visibly and marks the official source honestly', () => {
    const markup = page.slice(
      page.indexOf('<!-- BEGIN GENERATED FURTHER READING -->'),
      page.indexOf('<!-- END GENERATED FURTHER READING -->'),
    );
    for (const doi of expected) {
      expect(markup).toContain(`href="https://doi.org/${doi}"`);
      expect(markup).toContain(`>doi:${doi}</a>`);
      expect(readme).toContain(`[doi:${doi}](https://doi.org/${doi})`);
    }
    expect(markup).toContain('href="https://eprint.iacr.org/2026/1120" target="_blank" rel="noopener noreferrer">Official source (no DOI)</a>');
  });

  it('closes the page with Further reading, Related demos and the verse, in that order', () => {
    const order = ['<div id="app"></div>', '<section id="further-reading"', '<nav class="related-demos"', '<footer class="scripture-footer">']
      .map((part) => page.indexOf(part));
    expect(order.every((index) => index > 0)).toBe(true);
    expect([...order].sort((a, b) => a - b)).toEqual(order);
    expect(page).toContain('<p>So whether you eat or drink or whatever you do, do it all for the glory of God. — 1 Corinthians 10:31</p>');
  });
});
