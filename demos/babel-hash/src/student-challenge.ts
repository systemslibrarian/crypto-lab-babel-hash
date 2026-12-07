import { mountStudentWorkspace, type StudentExercise } from 'crypto-lab-hidden-bit/experiments';
import 'crypto-lab-hidden-bit/experiments/style.css';
import { createForgeChallenge, type Forgery, type MacMode } from './challenge/forge-challenge';

/** Resume SHA-256 from a published tag; sweep the secret length when it is unknown. */
export const LENGTH_EXTENSION_ATTACK = `async function attack(oracle) {
  const K = [0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
  const rotr = (x, n) => (x >>> n) | (x << (32 - n));
  // One SHA-256 compression: state h (8 words) absorbs one 64-byte block.
  const compress = (h, blk) => {
    const w = [];
    for (let i = 0; i < 16; i++) w[i] = ((blk[4*i] << 24) | (blk[4*i+1] << 16) | (blk[4*i+2] << 8) | blk[4*i+3]) >>> 0;
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i-15], 7) ^ rotr(w[i-15], 18) ^ (w[i-15] >>> 3);
      const s1 = rotr(w[i-2], 17) ^ rotr(w[i-2], 19) ^ (w[i-2] >>> 10);
      w[i] = (w[i-16] + s0 + w[i-7] + s1) >>> 0;
    }
    let [a, b, c, d, e, f, g, k] = h;
    for (let i = 0; i < 64; i++) {
      const t1 = (k + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + w[i]) >>> 0;
      const t2 = ((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) >>> 0;
      k = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    return [a, b, c, d, e, f, g, k].map((x, i) => (x + h[i]) >>> 0);
  };
  // SHA-256 padding for a message of len bytes: 0x80, zeros, 64-bit bit length.
  const pad = (len) => {
    const p = new Uint8Array(1 + (64 - ((len + 9) % 64)) % 64 + 8);
    p[0] = 0x80;
    for (let i = 0; i < 8; i++) p[p.length - 1 - i] = Number((BigInt(len) * 8n >> BigInt(8 * i)) & 0xffn);
    return p;
  };
  const cat = (...parts) => { const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0)); let o = 0; for (const p of parts) { out.set(p, o); o += p.length; } return out; };
  const bytes = (s) => Uint8Array.from(s, (ch) => ch.charCodeAt(0));

  const info = await oracle.info(null);
  const msg = bytes('user=guest');
  const ext = bytes('&admin=true');
  const tag = await oracle.tag(msg);
  const lengths = info.secretLength ? [info.secretLength] : Array.from({ length: 25 }, (_, i) => 8 + i);
  for (const s of lengths) {
    const glue = pad(s + msg.length);                      // what SHA-256 appended after secret || msg
    let h = Array.from({ length: 8 }, (_, i) => parseInt(tag.slice(8 * i, 8 * i + 8), 16));
    const tail = cat(ext, pad(s + msg.length + glue.length + ext.length));
    for (let o = 0; o < tail.length; o += 64) h = compress(h, tail.subarray(o, o + 64));
    const forged = { message: cat(msg, glue, ext), tag: h.map((x) => x.toString(16).padStart(8, '0')).join('') };
    if (info.secretLength || await oracle.verify(forged)) return forged;
  }
  return { message: cat(msg, ext), tag };                  // nothing verified: a guess
}`;

const starter = `async function attack(oracle) {
  // await oracle.info(null) → { mac, secretLength } (secretLength is null when hidden).
  // await oracle.tag(bytes) → tag hex for a message you choose; at most 4.
  // await oracle.verify({ message, tag }) → true or false; at most 32.
  // Return { message, tag }: a valid tag on a message you never asked to be tagged.
  const tag = await oracle.tag(new Uint8Array([1]));
  return { message: new Uint8Array([2]), tag };   // replace with your own forgery
}`;

const apiHint = 'async function attack(oracle) → { message: Uint8Array, tag: hex }. await oracle.info(null); await oracle.tag(Uint8Array) → hex (4); await oracle.verify({ message, tag }) → boolean (32).';

function exercise(id: string, mode: MacMode, label: string, description: string, worked: StudentExercise<Forgery>['worked']): StudentExercise<Forgery> {
  return {
    id, label, description, apiHint, starter, worked,
    inputHint: 'Each game draws a fresh random secret. You may ask for tags on up to 4 messages and check up to 32 candidates. The forged message must differ from every message you had tagged.',
    metric: { kind: 'forgery' },
    createGame: () => createForgeChallenge(mode),
  };
}

export const forgeExercises: readonly StudentExercise<Forgery>[] = [
  exercise('mac-prefix-known', 'prefix-known', 'SHA-256(secret ‖ message), secret length published',
    'The prefix MAC from the length-extension exhibit, with a 16-byte secret whose length is announced.',
    {
      source: LENGTH_EXTENSION_ATTACK,
      title: 'Resume SHA-256 from the tag',
      prediction: 'Success 1. The tag is SHA-256’s whole internal state after secret ‖ message ‖ padding. Starting from it, the program hashes the extension and new padding and gets the true tag of message ‖ glue ‖ extension, with no secret needed.',
      explanation: 'Merkle–Damgård hashes publish their chaining state as the digest. A MAC built as hash(secret ‖ message) therefore hands every reader the means to extend any tagged message.',
    }),
  exercise('mac-prefix', 'prefix', 'The same MAC, secret length hidden (8 to 32 bytes)',
    'The same construction, but the secret length is drawn freshly each game and never shown.',
    {
      source: LENGTH_EXTENSION_ATTACK,
      title: 'Sweep the secret length with the verifier',
      prediction: 'Success 1. The length only changes the glue padding; the program builds one candidate per length from 8 to 32 and the verifier accepts exactly the right one, within 25 of the 32 checks.',
      explanation: 'Hiding the secret’s length is not a defence: there are only a handful of plausible lengths, and a server that answers accept or reject tells the attacker which one it was.',
    }),
  exercise('mac-hmac', 'hmac', 'Control: HMAC-SHA-256',
    'HMAC under a fresh random secret. HMAC hashes the secret twice, inner and outer, so the published tag is not the state of the hash over the message.',
    {
      source: LENGTH_EXTENSION_ATTACK,
      title: 'The same program against HMAC',
      prediction: 'Success 0. No candidate verifies, because extending the outer hash’s state does not compute HMAC of the longer message. The program falls back to a guess, accepted with probability 2^−256.',
      explanation: 'This is the control. HMAC is a PRF if the compression function is, so tags on new messages look random to anyone without the key. The batch shows only that this program fails.',
    }),
];

export function mountForgeChallenge(after: Element): void {
  const panel = document.createElement('section');
  panel.id = 'attack-challenge';
  panel.setAttribute('aria-label', 'Student Attack Challenge');
  after.after(panel);
  mountStudentWorkspace(panel, {
    exercises: forgeExercises,
    heading: 'Attack Challenge: forge a tag without the secret',
    kicker: 'WRITE, PREDICT, TEST',
    intro: 'Write your own length-extension attack in JavaScript. Each game draws a fresh secret; your program must return a valid tag on a message it never had tagged. Predict how often it succeeds, then try it against HMAC.',
    rules: 'Each game draws a fresh secret. Your program returns { message, tag }. A win means the verifier accepts the tag and the message was never tagged for you; the shared runner calls this a forgery success rate. A fifth tag request, a 33rd verify, an exception or a timeout aborts the batch.',
    classroom: {
      title: 'A classroom experiment',
      steps: [
        'Run the length-extension exhibit above and note what the glue padding is.',
        'Write the attack for a published secret length, predict its success, and run a batch.',
        'Hide the length. Change the program to sweep lengths with the verifier, and run again.',
        'Run it on HMAC and explain why the same state-resuming trick no longer works.',
      ],
      handIn: 'Submit your program, predictions, exported JSON, batch history and Wilson intervals, and a paragraph on why hash(secret ‖ message) is not a MAC.',
      link: { href: 'https://github.com/systemslibrarian/crypto-lab-babel-hash/blob/main/docs/attack-challenge.md', label: 'Instructor and student worksheet' },
    },
    defaultTrials: 20,
    maxTrials: 200,
    exportFilename: 'babel-hash-length-extension-experiment.json',
  });
}
