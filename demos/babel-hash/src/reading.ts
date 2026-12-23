import {
  withReadingNotes,
  type ReadingPaper,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';
import readingList from './reading.json';

/** One record of src/reading.json, the page's Further reading list, which
 * scripts/reading-sync.mjs (npm run reading:write) writes into index.html and
 * README.md. Relevant sections were read from the catalog copies before its
 * notes were written. DOI metadata was verified with Crossref on 13 December 2026. */
export interface ReadingRecord {
  readonly label: string;
  readonly citation: string;
  readonly doi: string | null;
  readonly officialSource?: string;
  readonly linkLabel?: string;
  readonly noDoiReason?: string;
  readonly catalogId: string;
  readonly checkedUtc: string;
  readonly note: string;
}

export const READING_LIST: readonly ReadingRecord[] = readingList;

/** The three sources the Challenge card also cites, under the short names its links show. */
const CARD_SOURCES = {
  '10.6028/nist.fips.180-4': 'NIST FIPS 180-4 (2015)',
  '10.1007/978-3-642-01001-9_22': 'Dodis, Ristenpart and Shrimpton (2009)',
  '10.1007/s00145-014-9185-x': 'Bellare (2015)',
} as const;

/** The card's own sentences close that source's Further reading note, after this heading. */
const CARD_HEADING = 'Challenge: ';

const cardSource = ([doi, short]: [string, string]): { paper: ReadingPaper; why: string } => {
  const record = READING_LIST.find((entry) => entry.doi === doi);
  const start = record?.note.lastIndexOf(CARD_HEADING) ?? -1;
  if (!record || start < 0) throw new Error(`The Challenge card cites ${doi}, but src/reading.json has no Challenge note for it.`);
  return {
    paper: { doi, short, cite: record.citation.replace(/\.$/, ''), library: record.catalogId, checkedUtc: record.checkedUtc },
    why: record.note.slice(start + CARD_HEADING.length),
  };
};

export function withReading(id: 'challenge', card: StudentExerciseCard): StudentExerciseCard {
  const sources = Object.entries(CARD_SOURCES).map(cardSource);
  return withReadingNotes(
    {
      papers: Object.fromEntries(sources.map(({ paper }) => [paper.library, paper])),
      exhibits: { [id]: sources.map(({ paper, why }) => ({ paper: paper.library, why })) },
      labels: {},
    },
    id,
    card,
  );
}
