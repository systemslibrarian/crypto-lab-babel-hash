import 'crypto-lab-hidden-bit/experiments/style.css';
import { mountStudentWorkspace, type StudentExercise } from 'crypto-lab-hidden-bit/experiments';
import PYTHON_STARTER from '../python/starters/forge.py?raw';
import PYTHON_LENGTH_EXTENSION from '../python/solutions/length_extension.py?raw';

import { createForgeChallenge, type Forgery, type MacMode } from './challenge/forge-challenge';
import { withReading } from './reading';

export { PYTHON_LENGTH_EXTENSION, PYTHON_STARTER };

const apiHint = 'def forge(oracle) -> tuple[bytes, bytes] returns (message, tag). info(None) returns the mode and secretLength. tag(message) returns 32 bytes and permits four messages. verify((message, tag)) returns bool and permits 32 candidates.';

function exercise(
  id: string,
  mode: MacMode,
  label: string,
  description: string,
  prediction: string,
  explanation: string,
): StudentExercise<Forgery> {
  return {
    id,
    label,
    description,
    inputHint: 'Return a tuple containing a fresh message of 1–512 bytes and an exact 32-byte tag. The message must differ byte-for-byte from all messages sent to tag.',
    apiHint,
    metric: {
      kind: 'forgery',
      explanation: 'Independent games report accepted fresh-message forgeries and a Wilson success interval; there is no hidden-bit advantage metric.',
    },
    card: withReading('challenge', {
      construction: mode === 'hmac' ? 'HMAC-SHA-256 under a fresh secret' : 'SHA-256(secret || message) under a fresh secret',
      game: 'Return a valid 32-byte tag on a message that this game never tagged for you.',
      budget: 'Four tag calls and 32 private verification calls per game; malformed or excess calls fail closed.',
      predict: prediction,
    }),
    starter: 'async function attack(_oracle) { return { message: new Uint8Array(1), tag: new Uint8Array(32) }; }',
    python: { starter: PYTHON_STARTER, apiHint },
    worked: {
      source: 'async function attack(_oracle) { return { message: new Uint8Array(1), tag: new Uint8Array(32) }; }',
      pythonSource: PYTHON_LENGTH_EXTENSION,
      title: 'Resume SHA-256 from the published tag',
      prediction,
      explanation,
    },
    createGame: () => createForgeChallenge(mode),
  };
}

export const forgeExercises: readonly StudentExercise<Forgery>[] = [
  exercise(
    'mac-prefix-known',
    'prefix-known',
    'Prefix MAC · secret length published',
    'The raw prefix construction uses a fresh 16-byte secret and announces that length.',
    'Exact success in every game for the worked program.',
    'The tag is SHA-256’s complete chaining state after the secret, message and padding. With the length known, the program resumes that state over its extension and the correct final padding.',
  ),
  exercise(
    'mac-prefix',
    'prefix',
    'Prefix MAC · secret length hidden',
    'The same construction draws a fresh secret length uniformly from 8 through 32 and withholds it.',
    'Exact success in every game for the worked program, using at most 25 of 32 verifier calls.',
    'Each candidate length changes only the glue padding. The verifier identifies the unique correct candidate within the stated finite range; hiding this short length is not a defense.',
  ),
  exercise(
    'mac-hmac',
    'hmac',
    'Control · HMAC-SHA-256',
    'HMAC uses a fresh 8–32 byte secret and the same query limits, but its nested keyed construction does not expose a resumable prefix state.',
    'The worked extension program has only the 2^−256 blind-tag success probability after all candidates reject.',
    'Resuming the outer digest state does not compute HMAC of the longer message. A finite run with no wins demonstrates this program’s failure in the stated game; it is not a security proof.',
  ),
];

export function mountForgeChallenge(panel: HTMLElement): void {
  panel.classList.add('student-workspace');
  panel.setAttribute('aria-label', 'Challenge');
  mountStudentWorkspace(panel, {
    exercises: forgeExercises,
    kind: 'Forge',
    level: 'Intermediate',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    goal: 'Write a Python length-extension forgery, measure it against two prefix MACs, then apply the same program to HMAC.',
    intro: 'A raw secret-prefix hash exposes enough state to continue hashing without learning the secret. Your program receives only the published MAC interface and must commit to a fresh message and tag. Repeating the game with new secrets measures the exact vulnerable construction and its HMAC control.',
    rules: 'Every game samples a fresh secret. Python returns exactly a tuple of message bytes and 32 tag bytes. The tag oracle accepts at most four messages; the private verifier checks at most 32 candidates. A win requires a valid tag on a message never sent to the tag oracle. Wrong shapes, excess calls, caught oracle failures, exceptions and timeouts fail closed.',
    runtimeHint: 'Python runs in an isolated worker under an external deadline. Only copied mode, length, tag and verification results cross the bridge; the secret and private MAC computation remain in the authoritative browser game.',
    traceHint: 'The transcript lists only tag-query lengths, abbreviated public tags, and the count of verification candidates. It never exports the sampled secret or an unqueried valid pair.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Write the fresh-message forgery condition before implementing it.',
        'Predict the published-length result and identify the padding length used by SHA-256.',
        'Sweep the hidden range within the verifier budget and compare a fresh run identifier.',
        'Apply the unchanged program to HMAC and explain which state-resumption step fails.',
      ],
      handIn: 'Submit the Python source, predictions, completed run identifier, successes, Wilson interval, query plan, and a paragraph distinguishing a measured HMAC control from a proof.',
    },
    defaultTrials: 20,
    maxTrials: 200,
    pythonKit: { href: 'babel-hash-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'babel-hash-length-extension-experiment.json',
  });
}
