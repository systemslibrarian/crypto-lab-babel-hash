import { describe, expect, it } from 'vitest';
import { createHash, createHmac } from 'node:crypto';
import { createForgeChallenge, secretLength, TAG_LIMIT, VERIFY_LIMIT, type Forgery, type MacMode, type MacPlatform } from '../challenge/forge-challenge';
import { LENGTH_EXTENSION_ATTACK } from '../student-challenge';

function seeded(seed: number): MacPlatform {
  let a = seed >>> 0;
  const next = () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) & 0xff;
  };
  return { randomBytes: (n) => Uint8Array.from({ length: n }, next) };
}
function scripted(...chunks: number[][]): MacPlatform {
  return { randomBytes: (n) => { const c = chunks.shift(); if (!c || c.length !== n) throw new Error(`script wanted ${n}`); return Uint8Array.from(c); } };
}
const compile = (src: string) => new Function(`${src}\nreturn attack;`)() as (o: unknown) => Promise<Forgery>;
async function wins(mode: MacMode, games: number, seed0: number): Promise<number> {
  let w = 0;
  for (let i = 0; i < games; i++) {
    const game = await createForgeChallenge(mode, seeded(seed0 + i));
    if ((await game.finish(game.parseResult(await compile(LENGTH_EXTENSION_ATTACK)(game.oracles)))).won) w++;
  }
  return w;
}
const SECRET16 = new Array(16).fill(0).map((_, i) => i + 1);
const sha = (...parts: Uint8Array[]) => createHash('sha256').update(Buffer.concat(parts)).digest('hex');

describe('forgery challenger', () => {
  it('draws the secret length 16 when published, else uniformly in 8..32 by rejection', () => {
    expect(secretLength('prefix-known', scripted())).toBe(16);
    expect(secretLength('prefix', scripted([250], [255], [24]))).toBe(32);
    expect(secretLength('prefix', scripted([0]))).toBe(8);
  });

  it('tags with SHA-256(secret || m) or HMAC-SHA-256, checked against node:crypto', async () => {
    const m = Uint8Array.from([104, 105]);
    const pre = await createForgeChallenge('prefix-known', scripted(SECRET16));
    expect(await pre.oracles.tag(m)).toBe(sha(Uint8Array.from(SECRET16), m));
    const h = await createForgeChallenge('hmac', scripted([0], SECRET16.slice(0, 8)));
    expect(await h.oracles.tag(m)).toBe(createHmac('sha256', Buffer.from(SECRET16.slice(0, 8))).update(m).digest('hex'));
  });

  it('wins only for a valid tag on a message that was never tagged', async () => {
    const m = Uint8Array.from([1, 2, 3]);
    const g = await createForgeChallenge('prefix-known', scripted(SECRET16));
    const t = await g.oracles.tag(m) as string;
    expect((await g.finish({ message: m, tag: t })).won).toBe(false);
    const m2 = Uint8Array.from([9]);
    const g2 = await createForgeChallenge('prefix-known', scripted(SECRET16));
    expect((await g2.finish({ message: m2, tag: sha(Uint8Array.from(SECRET16), m2) })).won).toBe(true);
    const g3 = await createForgeChallenge('prefix-known', scripted(SECRET16));
    expect((await g3.finish({ message: m2, tag: '0'.repeat(64) })).won).toBe(false);
  });

  it('verify answers the true verdict and counts against its limit', async () => {
    const g = await createForgeChallenge('prefix-known', scripted(SECRET16));
    const m = Uint8Array.from([7]);
    expect(await g.oracles.verify({ message: m, tag: sha(Uint8Array.from(SECRET16), m) })).toBe(true);
    expect(await g.oracles.verify({ message: m, tag: 'f'.repeat(64) })).toBe(false);
    for (let i = 2; i < VERIFY_LIMIT; i++) await g.oracles.verify({ message: m, tag: 'f'.repeat(64) });
    await expect(g.oracles.verify({ message: m, tag: 'f'.repeat(64) })).rejects.toThrow(`This game verifies at most ${VERIFY_LIMIT} candidates.`);
    await expect(g.oracles.info(null)).rejects.toThrow(`This game verifies at most ${VERIFY_LIMIT} candidates.`);
  });

  it(`tags at most ${TAG_LIMIT} messages, and refuses malformed input with exact messages`, async () => {
    const g = await createForgeChallenge('prefix', seeded(1));
    for (let i = 0; i < TAG_LIMIT; i++) await g.oracles.tag(Uint8Array.of(i));
    await expect(g.oracles.tag(Uint8Array.of(9))).rejects.toThrow(`This game tags at most ${TAG_LIMIT} messages.`);
    const cases: [string, unknown, string][] = [
      ['tag', new Uint8Array(0), 'A message to tag must have 1 to 256 bytes.'],
      ['tag', new Uint8Array(257), 'A message to tag must have 1 to 256 bytes.'],
      ['tag', 'text', 'A message to tag must be a Uint8Array.'],
      ['verify', { message: Uint8Array.of(1), tag: 'ABC' }, 'A tag must be 64 lowercase hexadecimal digits.'],
      ['info', 1, 'Call info(null).'],
    ];
    for (const [oracle, arg, message] of cases) {
      const g2 = await createForgeChallenge('prefix', seeded(2));
      await expect((g2.oracles as Record<string, (a: unknown) => Promise<unknown>>)[oracle](arg)).rejects.toThrow(message);
    }
    const g3 = await createForgeChallenge('prefix', seeded(3));
    expect(() => g3.parseResult({ message: new Uint8Array(513), tag: '0'.repeat(64) })).toThrow('The forged message must have 1 to 512 bytes.');
  });

  it('rejects a result while a query is outstanding, and closes after finish', async () => {
    const g = await createForgeChallenge('hmac', seeded(4));
    const inflight = g.oracles.tag(Uint8Array.of(1));
    await expect(g.finish({ message: Uint8Array.of(2), tag: '0'.repeat(64) })).rejects.toThrow('Await every oracle query before returning an answer.');
    await expect(inflight).rejects.toThrow('Await every oracle query before returning an answer.');
    const g2 = await createForgeChallenge('hmac', seeded(5));
    await g2.finish({ message: Uint8Array.of(2), tag: '0'.repeat(64) });
    await expect(g2.oracles.tag(Uint8Array.of(1))).rejects.toThrow('This game is already closed.');
  });

  it('hides the secret length unless the exercise publishes it', async () => {
    const g = await createForgeChallenge('prefix', seeded(6));
    expect(await g.oracles.info(null)).toEqual({ mac: 'SHA-256(secret || message)', secretLength: null });
    const g2 = await createForgeChallenge('prefix-known', seeded(6));
    expect(await g2.oracles.info(null)).toEqual({ mac: 'SHA-256(secret || message)', secretLength: 16 });
  });
});

describe('worked program', () => {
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
