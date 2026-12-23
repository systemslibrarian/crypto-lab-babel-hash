/**
 * MAC forgery challenge for the student Attack Challenge (GAME-SEARCH).
 *
 * Each game draws a fresh secret. The program may ask for tags on messages of
 * its choice and may check candidate (message, tag) pairs against the verifier.
 * It wins by returning a valid tag on a message it never asked to be tagged.
 *
 *   prefix-known   tag = SHA-256(secret || m), secret length published (16 bytes)
 *   prefix         the same MAC, secret length secret (8 to 32 bytes)
 *   hmac           HMAC-SHA-256 under the same kind of secret (the control)
 */
import type { StudentGame, StudentQuery } from 'crypto-lab-hidden-bit/experiments';
import { bytesToHex, hexToBytes } from '../crypto/hash';
import { sha256PrefixMacBytes } from '../crypto/length-extension';

export type MacMode = 'prefix-known' | 'prefix' | 'hmac';
export const MODES: readonly MacMode[] = ['prefix-known', 'prefix', 'hmac'];
export const TAG_LIMIT = 4;
export const VERIFY_LIMIT = 32;
export const MAX_QUERY_BYTES = 256;
export const MAX_FORGERY_BYTES = 512;
export const WON_TITLE = 'Forgery accepted: a correct tag on a new message';
export const REPLAY_TITLE = 'Not a forgery: you sent this message to tag';
export const REJECTED_TITLE = 'Tag rejected: it is not the tag of your message';

export interface MacPlatform {
  randomBytes(length: number): Uint8Array;
}
const webPlatform: MacPlatform = { randomBytes: (n) => crypto.getRandomValues(new Uint8Array(n)) };

function fresh(platform: MacPlatform, length: number): Uint8Array {
  const out = platform.randomBytes(length);
  if (!(out instanceof Uint8Array) || out.length !== length) throw new Error('Random source returned an invalid byte string.');
  return out;
}

/** Secret length: 16 when published, else uniform in 8..32 by rejection from one byte. */
export function secretLength(mode: MacMode, platform: MacPlatform): number {
  if (mode === 'prefix-known') return 16;
  for (;;) {
    const v = fresh(platform, 1)[0];
    if (v < 250) return 8 + (v % 25);
  }
}

async function hmacHex(secret: Uint8Array, message: Uint8Array): Promise<string> {
  const key = await crypto.subtle.importKey('raw', secret as BufferSource, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return bytesToHex(new Uint8Array(await crypto.subtle.sign('HMAC', key, message as BufferSource)));
}

export async function macHex(mode: MacMode, secret: Uint8Array, message: Uint8Array): Promise<string> {
  return mode === 'hmac' ? hmacHex(secret, message) : sha256PrefixMacBytes(secret, message);
}

function bytesArg(raw: unknown, name: string, max: number): Uint8Array {
  if (!(raw instanceof Uint8Array)) throw new TypeError(`${name} must be bytes.`);
  if (raw.length < 1 || raw.length > max) throw new RangeError(`${name} must have 1 to ${max} bytes.`);
  return raw.slice();
}
function tagBytes(raw: unknown): Uint8Array {
  if (!(raw instanceof Uint8Array)) throw new TypeError('A tag must be bytes.');
  const tag = raw.slice();
  if (tag.length !== 32) throw new TypeError('A tag must contain exactly 32 bytes.');
  return tag;
}

export interface Forgery { message: Uint8Array; tag: Uint8Array }

function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  return left.length === right.length && left.every((byte, index) => byte === right[index]);
}

function verifyTuple(raw: unknown): Forgery {
  if (!Array.isArray(raw) || raw.length !== 2) throw new TypeError('verify expects (message, tag).');
  return {
    message: bytesArg(raw[0], 'The message to verify', MAX_FORGERY_BYTES),
    tag: tagBytes(raw[1]),
  };
}

export async function createForgeChallenge(mode: MacMode, platform: MacPlatform = webPlatform): Promise<StudentGame<Forgery>> {
  if (!MODES.includes(mode)) throw new TypeError('Unknown construction.');
  const secret = fresh(platform, secretLength(mode, platform));
  const tagged = new Set<string>();
  const transcript: StudentQuery[] = [];
  let tags = 0;
  let verifies = 0;
  let pending = 0;
  let closed = false;
  let failure: Error | undefined;
  const fail = (cause: unknown): never => {
    failure ??= cause instanceof Error ? cause : new Error('The oracle failed.');
    throw failure;
  };
  const checkOpen = (): void => {
    if (failure) throw failure;
    if (closed) throw new Error('This game is already closed.');
  };
  const run = async <T>(work: () => Promise<T>): Promise<T> => {
    pending += 1;
    try {
      await Promise.resolve();
      const out = await work();
      checkOpen();
      return out;
    } catch (error) {
      return fail(error);
    } finally {
      pending -= 1;
    }
  };
  const parseResult = (raw: unknown): Forgery => {
    checkOpen();
    try {
      if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) throw new TypeError('forge(oracle) must return (message, tag), both bytes.');
      const r = raw as Record<string, unknown>;
      const keys = Object.keys(r);
      if (keys.length !== 2 || !keys.includes('message') || !keys.includes('tag')) throw new TypeError('forge(oracle) must return (message, tag), both bytes.');
      return { message: bytesArg(r.message, 'The forged message', MAX_FORGERY_BYTES), tag: tagBytes(r.tag) };
    } catch (error) {
      return fail(error);
    }
  };
  return {
    oracles: Object.freeze({
      info: async (arg: unknown) => {
        checkOpen();
        if (arg !== null) return fail(new TypeError('Call info(None).'));
        return { mac: mode === 'hmac' ? 'HMAC-SHA-256' : 'SHA-256(secret || message)', secretLength: mode === 'prefix-known' ? 16 : null };
      },
      tag: async (arg: unknown) => {
        checkOpen();
        let message: Uint8Array;
        try {
          message = bytesArg(arg, 'A message to tag', MAX_QUERY_BYTES);
          if (tags >= TAG_LIMIT) throw new RangeError(`This game tags at most ${TAG_LIMIT} messages.`);
          tags += 1;
          tagged.add(bytesToHex(message));
        } catch (error) {
          return fail(error);
        }
        return run(async () => {
          const tag = hexToBytes(await macHex(mode, secret, message));
          transcript.push({ method: 'tag', input: `${message.length} bytes`, output: `${bytesToHex(tag).slice(0, 16)}…` });
          return tag;
        });
      },
      verify: async (arg: unknown) => {
        checkOpen();
        let candidate: Forgery;
        try {
          candidate = verifyTuple(arg);
          if (verifies >= VERIFY_LIMIT) throw new RangeError(`This game verifies at most ${VERIFY_LIMIT} candidates.`);
          verifies += 1;
        } catch (error) {
          return fail(error);
        }
        return run(async () => equalBytes(hexToBytes(await macHex(mode, secret, candidate.message)), candidate.tag));
      },
    }),
    parseResult,
    finish: async (answer: Forgery) => {
      const forgery = parseResult(answer);
      if (pending !== 0) return fail(new Error('Await every oracle query before returning an answer.'));
      closed = true;
      const isFresh = !tagged.has(bytesToHex(forgery.message));
      const valid = equalBytes(hexToBytes(await macHex(mode, secret, forgery.message)), forgery.tag);
      const won = isFresh && valid;
      if (verifies > 0) transcript.push({ method: 'verify', input: `${verifies} candidate${verifies === 1 ? '' : 's'}`, output: 'accept / reject' });
      return {
        won,
        title: won ? WON_TITLE : !isFresh ? REPLAY_TITLE : REJECTED_TITLE,
        detail: `The secret was ${secret.length} bytes long. Your message has ${forgery.message.length} bytes, and the verifier ${valid ? 'accepted' : 'rejected'} its tag.`,
        queries: transcript.map((q) => ({ ...q })),
        record: { construction: mode, secretLength: secret.length, tagCalls: tags, verifyCalls: verifies },
      };
    },
    dispose: () => { closed = true; },
  };
}

