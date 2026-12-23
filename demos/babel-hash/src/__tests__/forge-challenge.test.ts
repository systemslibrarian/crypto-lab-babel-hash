import { createHash, createHmac } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

import fixture from '../../python/fixtures/mac-vectors.json';
import {
  createForgeChallenge, REJECTED_TITLE, REPLAY_TITLE, secretLength, TAG_LIMIT, VERIFY_LIMIT, WON_TITLE,
  type Forgery, type MacMode, type MacPlatform,
} from '../challenge/forge-challenge';
import { buildForgedMessageBytes, lengthExtensionForge } from '../crypto/length-extension';
import { bytesToHex, hexToBytes } from '../crypto/hash';
import { PYTHON_LENGTH_EXTENSION, PYTHON_STARTER } from '../student-challenge';

function seeded(seed: number): MacPlatform {
  let a = seed >>> 0;
  const next = (): number => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) & 0xff;
  };
  return { randomBytes: (length) => Uint8Array.from({ length }, next) };
}

function scripted(...chunks: number[][]): MacPlatform {
  return {
    randomBytes: (length) => {
      const chunk = chunks.shift();
      if (!chunk || chunk.length !== length) throw new Error(`script wanted ${length}`);
      return Uint8Array.from(chunk);
    },
  };
}

const SECRET16 = new Array(16).fill(0).map((_, index) => index + 1);
const sha = (...parts: Uint8Array[]): Uint8Array => new Uint8Array(createHash('sha256').update(Buffer.concat(parts)).digest());

async function lengthExtension(game: Awaited<ReturnType<typeof createForgeChallenge>>): Promise<Forgery> {
  const message = 'user=guest';
  const extension = '&admin=true';
  const info = await game.oracles.info(null) as { secretLength: number | null };
  const observed = await game.oracles.tag(new TextEncoder().encode(message)) as Uint8Array;
  const lengths = info.secretLength === null ? Array.from({ length: 25 }, (_, index) => 8 + index) : [info.secretLength];
  for (const length of lengths) {
    const attack = lengthExtensionForge(bytesToHex(observed), message, length, extension);
    const candidate: Forgery = {
      message: buildForgedMessageBytes(message, length, extension),
      tag: hexToBytes(attack.forgeryMAC),
    };
    if (info.secretLength !== null || await game.oracles.verify([candidate.message, candidate.tag])) return candidate;
  }
  return { message: new TextEncoder().encode(message + extension), tag: observed };
}

async function wins(mode: MacMode, games: number, seed0: number): Promise<number> {
  let total = 0;
  for (let index = 0; index < games; index += 1) {
    const game = await createForgeChallenge(mode, seeded(seed0 + index));
    total += Number((await game.finish(game.parseResult(await lengthExtension(game)))).won);
  }
  return total;
}

describe('forgery challenger', () => {
  it('keeps the browser starter and solution identical to the downloadable kit', () => {
    expect(PYTHON_STARTER).toBe(readFileSync(new URL('../../python/starters/forge.py', import.meta.url), 'utf8'));
    expect(PYTHON_LENGTH_EXTENSION).toBe(readFileSync(new URL('../../python/solutions/length_extension.py', import.meta.url), 'utf8'));
  });

  it('reproduces the shared prefix and HMAC fixture independently', async () => {
    const secret = hexToBytes(fixture.secret);
    const message = hexToBytes(fixture.message);
    expect(bytesToHex(sha(secret, message))).toBe(fixture.prefix_tag);
    expect(createHmac('sha256', secret).update(message).digest('hex')).toBe(fixture.hmac_tag);
    const prefix = await createForgeChallenge('prefix-known', scripted(Array.from(secret)));
    expect(bytesToHex(await prefix.oracles.tag(message) as Uint8Array)).toBe(fixture.prefix_tag);
    const control = await createForgeChallenge('hmac', scripted([8], Array.from(secret.subarray(0, 16))));
    expect(bytesToHex(await control.oracles.tag(message) as Uint8Array)).toBe(createHmac('sha256', secret.subarray(0, 16)).update(message).digest('hex'));
  });

  it('draws the secret length 16 when published, else uniformly in 8..32 by rejection', () => {
    expect(secretLength('prefix-known', scripted())).toBe(16);
    expect(secretLength('prefix', scripted([250], [255], [24]))).toBe(32);
    expect(secretLength('prefix', scripted([0]))).toBe(8);
  });

  it('wins only for a valid raw tag on a message that was never tagged', async () => {
    const message = Uint8Array.from([1, 2, 3]);
    const replay = await createForgeChallenge('prefix-known', scripted(SECRET16));
    const observed = await replay.oracles.tag(message) as Uint8Array;
    expect((await replay.finish({ message, tag: observed })).won).toBe(false);
    const freshMessage = Uint8Array.of(9);
    const valid = await createForgeChallenge('prefix-known', scripted(SECRET16));
    expect((await valid.finish({ message: freshMessage, tag: sha(Uint8Array.from(SECRET16), freshMessage) })).won).toBe(true);
    const invalid = await createForgeChallenge('prefix-known', scripted(SECRET16));
    expect((await invalid.finish({ message: freshMessage, tag: new Uint8Array(32) })).won).toBe(false);
  });

  it('verify answers the true tuple verdict and counts against its limit', async () => {
    const game = await createForgeChallenge('prefix-known', scripted(SECRET16));
    const message = Uint8Array.of(7);
    const valid = sha(Uint8Array.from(SECRET16), message);
    expect(await game.oracles.verify([message, valid])).toBe(true);
    expect(await game.oracles.verify([message, new Uint8Array(32).fill(0xff)])).toBe(false);
    for (let index = 2; index < VERIFY_LIMIT; index += 1) await game.oracles.verify([message, new Uint8Array(32)]);
    await expect(game.oracles.verify([message, new Uint8Array(32)])).rejects.toThrow(`This game verifies at most ${VERIFY_LIMIT} candidates.`);
    await expect(game.oracles.info(null)).rejects.toThrow(`This game verifies at most ${VERIFY_LIMIT} candidates.`);
  });

  it(`tags at most ${TAG_LIMIT} messages, and refuses malformed input with exact messages`, async () => {
    const game = await createForgeChallenge('prefix', seeded(1));
    for (let index = 0; index < TAG_LIMIT; index += 1) await game.oracles.tag(Uint8Array.of(index));
    await expect(game.oracles.tag(Uint8Array.of(9))).rejects.toThrow(`This game tags at most ${TAG_LIMIT} messages.`);
    const cases: [string, unknown, string][] = [
      ['tag', new Uint8Array(0), 'A message to tag must have 1 to 256 bytes.'],
      ['tag', new Uint8Array(257), 'A message to tag must have 1 to 256 bytes.'],
      ['tag', 'text', 'A message to tag must be bytes.'],
      ['verify', [Uint8Array.of(1), new Uint8Array(31)], 'A tag must contain exactly 32 bytes.'],
      ['verify', [Uint8Array.of(1), new Uint8Array(33)], 'A tag must contain exactly 32 bytes.'],
      ['verify', [new Uint8Array(513), new Uint8Array(32)], 'The message to verify must have 1 to 512 bytes.'],
      ['verify', [Uint8Array.of(1)], 'verify expects (message, tag).'],
      ['verify', { message: Uint8Array.of(1), tag: new Uint8Array(32) }, 'verify expects (message, tag).'],
      ['info', 1, 'Call info(None).'],
      ['info', [], 'Call info(None).'],
    ];
    for (const [oracle, argument, message] of cases) {
      const fresh = await createForgeChallenge('prefix', seeded(2));
      await expect((fresh.oracles as Record<string, (value: unknown) => Promise<unknown>>)[oracle](argument)).rejects.toThrow(message);
    }
    const oversized = await createForgeChallenge('prefix', seeded(3));
    expect(() => oversized.parseResult({ message: new Uint8Array(513), tag: new Uint8Array(32) })).toThrow('The forged message must have 1 to 512 bytes.');
    const wrong = await createForgeChallenge('prefix', seeded(4));
    expect(() => wrong.parseResult({ message: Uint8Array.of(1), tag: new Uint8Array(32), extra: true })).toThrow('must return (message, tag)');
  });

  it('rejects a result while a query is outstanding, and closes after finish', async () => {
    const game = await createForgeChallenge('hmac', seeded(4));
    const inflight = game.oracles.tag(Uint8Array.of(1));
    await expect(game.finish({ message: Uint8Array.of(2), tag: new Uint8Array(32) })).rejects.toThrow('Await every oracle query before returning an answer.');
    await expect(inflight).rejects.toThrow('Await every oracle query before returning an answer.');
    const closed = await createForgeChallenge('hmac', seeded(5));
    await closed.finish({ message: Uint8Array.of(2), tag: new Uint8Array(32) });
    await expect(closed.oracles.tag(Uint8Array.of(1))).rejects.toThrow('This game is already closed.');
  });

  it('names each outcome in plain words', async () => {
    const secret = Uint8Array.from(SECRET16);
    const won = await createForgeChallenge('prefix-known', scripted(SECRET16));
    const fresh = Uint8Array.of(9, 9);
    expect(await won.finish({ message: fresh, tag: sha(secret, fresh) })).toMatchObject({
      won: true,
      title: WON_TITLE,
      detail: 'The secret was 16 bytes long. Your message has 2 bytes, and the verifier accepted its tag.',
    });
    const replay = await createForgeChallenge('prefix-known', scripted(SECRET16));
    const tagged = await replay.oracles.tag(fresh) as Uint8Array;
    expect(await replay.finish({ message: fresh, tag: tagged })).toMatchObject({ won: false, title: REPLAY_TITLE });
    const rejected = await createForgeChallenge('prefix-known', scripted(SECRET16));
    expect(await rejected.finish({ message: fresh, tag: new Uint8Array(32) })).toMatchObject({
      won: false,
      title: REJECTED_TITLE,
      detail: 'The secret was 16 bytes long. Your message has 2 bytes, and the verifier rejected its tag.',
    });
    expect(new Set([WON_TITLE, REPLAY_TITLE, REJECTED_TITLE]).size).toBe(3);
  });

  it('draws a fresh secret from crypto randomness in every game', async () => {
    const webCrypto = globalThis.crypto;
    const original = webCrypto.getRandomValues.bind(webCrypto);
    let calls = 0;
    Object.defineProperty(webCrypto, 'getRandomValues', {
      configurable: true,
      value: (array: Uint8Array<ArrayBuffer>): Uint8Array<ArrayBuffer> => {
        calls += 1;
        return original(array);
      },
    });
    try {
      const message = Uint8Array.of(1, 2, 3);
      const tags = new Set<string>();
      for (let index = 0; index < 8; index += 1) {
        const game = await createForgeChallenge('prefix-known');
        tags.add(bytesToHex(await game.oracles.tag(message) as Uint8Array));
      }
      expect(tags.size).toBe(8);
      expect(calls).toBeGreaterThan(0);
      const lengths = new Set<number>();
      for (let index = 0; index < 600; index += 1) {
        const game = await createForgeChallenge('prefix');
        const outcome = await game.finish({ message: Uint8Array.of(1), tag: new Uint8Array(32) });
        lengths.add((outcome.record as { secretLength: number }).secretLength);
      }
      expect(Math.min(...lengths)).toBe(8);
      expect(Math.max(...lengths)).toBe(32);
      expect(lengths.size).toBe(25);
    } finally {
      delete (webCrypto as { getRandomValues?: unknown }).getRandomValues;
    }
  });

  it('hides the secret length unless the exercise publishes it', async () => {
    const hidden = await createForgeChallenge('prefix', seeded(6));
    expect(await hidden.oracles.info(null)).toEqual({ mac: 'SHA-256(secret || message)', secretLength: null });
    const published = await createForgeChallenge('prefix-known', seeded(6));
    expect(await published.oracles.info(null)).toEqual({ mac: 'SHA-256(secret || message)', secretLength: 16 });
  });
});

describe('worked program derivation', () => {
  it('forges every game when the secret length is published', async () => {
    expect(await wins('prefix-known', 20, 100)).toBe(20);
  });
  it('forges every game when it must sweep the secret length', async () => {
    expect(await wins('prefix', 20, 200)).toBe(20);
  });
  it('forges no HMAC game', async () => {
    expect(await wins('hmac', 10, 300)).toBe(0);
  });
});
