import 'crypto-lab-hidden-bit/experiments/style.css';
import { mountStudentWorkspace, type StudentExercise } from 'crypto-lab-hidden-bit/experiments';
import PYTHON_STARTER from '../python/starters/forge.py?raw';
import PYTHON_LENGTH_EXTENSION from '../python/solutions/length_extension.py?raw';

import { createForgeChallenge, type Forgery, type MacMode } from './challenge/forge-challenge';
import { withReading } from './reading';

export { PYTHON_LENGTH_EXTENSION, PYTHON_STARTER };

const apiHint = 'def forge(oracle) -> tuple[bytes, bytes]: return (message, tag). oracle.info(None) returns a dict: "mac" is the name of the MAC, and "secretLength" is 16, or None when the length is hidden. oracle.tag(message) returns the 32-byte tag of a message of 1 to 256 bytes, at most 4 times in a game. oracle.verify((message, tag)) returns True or False, at most 32 times in a game.';

function exercise(
  id: string,
  mode: MacMode,
  label: string,
  description: string,
  predict: string,
  prediction: string,
  explanation: string,
): StudentExercise<Forgery> {
  return {
    id,
    label,
    description,
    inputHint: 'Return (message, tag): a message of 1 to 512 bytes that you never sent to tag, and its correct 32-byte tag.',
    apiHint,
    metric: {
      kind: 'forgery',
      explanation: 'Each game uses a new secret. The success rate is the share of games in which the verifier accepted your tag on a new message. The Wilson interval shows how far the true rate may be from this sample.',
    },
    card: withReading('challenge', {
      construction: mode === 'hmac' ? 'HMAC-SHA-256 with a new random secret in each game' : 'SHA-256(secret || message) with a new random secret in each game',
      game: 'Return the correct 32-byte tag for a message that you never sent to tag.',
      budget: 'At most 4 calls to tag and 32 calls to verify in each game. A call over the limit, or with a wrong input, ends the game with an error.',
      predict,
    }),
    starter: 'async function attack(_oracle) { return { message: new Uint8Array(1), tag: new Uint8Array(32) }; }',
    python: { starter: PYTHON_STARTER, apiHint },
    worked: {
      source: 'async function attack(_oracle) { return { message: new Uint8Array(1), tag: new Uint8Array(32) }; }',
      pythonSource: PYTHON_LENGTH_EXTENSION,
      title: 'Continue SHA-256 from the tag',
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
    'The tag is SHA-256(secret || message). The secret is 16 bytes long, and info() tells you so.',
    'The secret length is known. How often should a correct length-extension program win, and why?',
    'It wins every game.',
    'A SHA-256 tag is the whole hash state after secret || message || padding. The program loads that state, hashes the extension and the new final padding, and gets the tag of message || padding || extension. It needs the secret length only to build the padding, and here the length is 16.',
  ),
  exercise(
    'mac-prefix',
    'prefix',
    'Prefix MAC · secret length hidden',
    'The same MAC, but info() does not tell you the secret length. In each game it is a new random length from 8 to 32 bytes.',
    'There are 25 possible lengths and 32 verify calls. Can you still win every game? How many verify calls do you need at most?',
    'It wins every game and uses at most 25 verify calls in a game.',
    'Only the padding depends on the secret length. The program builds one candidate for each length from 8 to 32 and checks it with verify. Only the candidate with the right length is accepted, so hiding a short secret length does not protect this MAC.',
  ),
  exercise(
    'mac-hmac',
    'hmac',
    'Control · HMAC-SHA-256',
    'HMAC-SHA-256 with a secret of 8 to 32 bytes and the same limits. This is the control: the length-extension idea should not work here.',
    'Run your SHA-256 program unchanged. What success rate do you expect against HMAC, and why?',
    'It wins no game. All 25 candidates are rejected, and the pair it returns at the end is wrong. Each of these tries is right only by pure luck, with probability about 2^-256.',
    'HMAC hashes the message inside a second, keyed hash, and the tag is the result of that outer hash. Continuing from the tag does not give the HMAC of a longer message. A run with no wins shows that this program fails; it does not prove that HMAC is secure.',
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
    goal: 'Write a Python program that forges a tag for SHA-256(secret || message) without the secret. Then run the same program against HMAC-SHA-256.',
    intro: 'The tag SHA-256(secret || message) is the whole hash state after the secret, the message and the padding. Your program can continue hashing from that state, so it can make a correct tag for a longer message without the secret. This is the attack from tab 2, Length extension. HMAC-SHA-256 from tab 3 is the control: there the same program should fail.',
    rules: 'Each game draws a new random secret. Your program may call tag(message) at most 4 times and verify((message, tag)) at most 32 times. It returns (message, tag): a message of 1 to 512 bytes and a tag of exactly 32 bytes. You win when the tag is correct for the message and you never sent that message to tag. A wrong type, a call over a limit, an error in your program or a game longer than 4 seconds stops the run with an error, even if your program catches the error.',
    runtimeHint: 'Your Python runs in a separate worker. It sees only the answers of info, tag and verify. The secret and the MAC stay in the page, outside your program.',
    traceHint: 'The record shows the length of each message you sent to tag, the first bytes of each tag, and how many candidates you sent to verify. It never shows the secret.',
    languages: ['python'],
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Write the win rule in your own words: which message must be new, and which tag must be correct?',
        'For the 16-byte secret, work out the padding SHA-256 adds after secret || message. Then predict the success rate.',
        'For the hidden length, plan how to try every length from 8 to 32 within the 32 verify calls.',
        'Run the same program against HMAC-SHA-256 and explain which step of your attack fails.',
      ],
      handIn: 'Hand in your Python program, your predictions, and the file from Export experiment JSON (it has the run identifier, the wins and the Wilson interval). Add one paragraph: why does zero wins against HMAC not prove that HMAC is secure?',
    },
    defaultTrials: 20,
    maxTrials: 200,
    pythonKit: { href: 'babel-hash-python-kit.zip', label: 'Download the Python kit' },
    exportFilename: 'babel-hash-length-extension-experiment.json',
  });
}
