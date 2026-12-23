import {
  renderReadingSection,
  withReadingNotes,
  type ReadingData,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';

/** Relevant sections were read from the catalog copies before these notes were
 * written. DOI metadata was verified with Crossref on 13 December 2026. */
export const READING_DATA = {
  papers: {
    sha256: {
      doi: '10.6028/nist.fips.180-4',
      cite: 'National Institute of Standards and Technology (US), “Secure hash standard,” Federal Information Processing Standards Publication 180-4, 2015',
      short: 'NIST FIPS 180-4 (2015)',
      library: 'CL18621',
      checkedUtc: '2026-12-13',
    },
    sha3: {
      doi: '10.6028/nist.fips.202',
      cite: 'National Institute of Standards and Technology (US), “SHA-3 standard: Permutation-based hash and extendable-output functions,” Federal Information Processing Standards Publication 202, 2015',
      short: 'NIST FIPS 202 (2015)',
      library: 'CL18620',
      checkedUtc: '2026-12-13',
    },
    merkle: {
      doi: '10.1007/978-3-642-01001-9_22',
      cite: 'Yevgeniy Dodis, Thomas Ristenpart and Thomas Shrimpton, “Salvaging Merkle-Damgård for Practical Applications,” Lecture Notes in Computer Science, 2009, pp. 371–388',
      short: 'Dodis, Ristenpart and Shrimpton (2009)',
      library: 'EP2009-0177',
      checkedUtc: '2026-12-13',
    },
    hmac: {
      doi: '10.1007/s00145-014-9185-x',
      cite: 'Mihir Bellare, “New Proofs for NMAC and HMAC: Security without Collision Resistance,” Journal of Cryptology, 28(4), 2015, pp. 844–878',
      short: 'Bellare (2015)',
      library: 'EP2006-0043',
      checkedUtc: '2026-12-13',
    },
    reduced: {
      url: 'https://eprint.iacr.org/2026/1120',
      cite: 'Yingxin Li, Zhuolong Zhang, Muzhou Li, Fukang Liu, Haifeng Qian and Jinwei Zhu, “Pushing Collision Attacks on SHA-2 to 39 Steps,” Cryptology ePrint Archive, Report 2026/1120, 2026',
      short: 'Li et al. (2026)',
      library: 'CL5581',
      checkedUtc: '2026-12-13',
    },
  },
  exhibits: {
    'panel-avalanche': [
      { paper: 'sha256', why: 'Sections 5–6 specify the padding, schedule and compression steps behind the SHA-256 bit-diffusion display.' },
      { paper: 'sha3', why: 'Algorithm 8 and Sections 5–6 define SHA3-256’s sponge parameters and domain suffix used by the comparison.' },
    ],
    'panel-length': [
      { paper: 'sha256', why: 'The padding and preprocessing sections specify the strengthened padding that the forged message reconstructs.' },
      { paper: 'merkle', why: 'The introduction isolates the secret-prefix extension problem and distinguishes it from collision resistance.' },
    ],
    'panel-hmac': [
      { paper: 'hmac', why: 'Section 1 and the security analyses explain the nested keyed construction and the conditional scope of its guarantee.' },
    ],
    'reduced-sha2': [
      { paper: 'reduced', why: 'The introduction, comparison table and attack-analysis sections separate the reduced-step work factors from the supplied 36-step pair and from full SHA-256.' },
    ],
    challenge: [
      { paper: 'sha256', why: 'Defines the SHA-256 padding and the hash value, which is the final hash state. The forgery in this Challenge continues from that state.' },
      { paper: 'merkle', why: 'Discusses the secret-prefix construction, hash(secret || message), that the two SHA-256 games use.' },
      { paper: 'hmac', why: 'Gives the security result for HMAC that makes it the control here. A run with no wins shows only that this program fails; it is not a proof.' },
    ],
  },
  labels: {
    'panel-avalanche': 'Exhibit 1 — avalanche and constructions',
    'panel-length': 'Exhibit 2 — length extension',
    'panel-hmac': 'Exhibit 3 — HMAC control',
    'reduced-sha2': 'Reduced-step SHA-2 research',
    challenge: 'Challenge',
  },
} as const satisfies ReadingData;

export function withReading(id: string, card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(READING_DATA, id, card);
}

export function readingSectionMarkup(): string {
  return renderReadingSection(READING_DATA);
}
