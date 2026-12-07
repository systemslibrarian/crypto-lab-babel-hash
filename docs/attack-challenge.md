# Attack Challenge: forge a tag without the secret

Worksheet for instructors and students. The challenge is the **Attack Challenge**
section below the tabs on the live page. It runs in the shared Crypto Lab
student runner (`crypto-lab-hidden-bit`), pinned at a reviewed commit.

## The game

This is the forgery game for a MAC.

1. Each game draws a fresh random secret.
2. The program may call `tag(bytes)` up to 4 times, and `verify({ message, tag })`
   up to 32 times, as a server that answers accept or reject would allow.
3. It returns `{ message, tag }`. **It wins if the verifier accepts the tag
   and the message was never passed to `tag`.**

| Exercise | MAC | Secret |
|---|---|---|
| Published length | SHA-256(secret ‖ message) | 16 bytes, length announced |
| Hidden length | SHA-256(secret ‖ message) | 8 to 32 bytes, uniform, never shown |
| Control | HMAC-SHA-256 | 8 to 32 bytes |

## Predictions, worked out before the code

| Program | Exercise | Predicted success |
|---|---|---|
| Resume SHA-256 from the tag over the extension and new padding | Published length | 1 |
| Same, one candidate per length 8–32, checked with `verify` | Hidden length | 1, using 25 of the 32 checks |
| Same program | HMAC | 0: no candidate verifies, and the fallback guess is accepted with probability 2^−256 |

The worked program carries its own SHA-256 compression function. The lab's
length-extension exhibit shows the same glue padding, step by step.

## How the checker is tested

`demos/babel-hash/src/__tests__/forge-challenge.test.ts` covers the following:

- **The tags.** They are SHA-256(secret ‖ m) or HMAC-SHA-256, checked
  independently against `node:crypto`.
- **The secret length.** It is uniform by rejection, and hidden unless the
  exercise publishes it.
- **Scoring.** A game is won only by a valid tag on a message that was never
  tagged.
- **`verify`.** It answers the true verdict.
- **The rules.** Tag and verify limits, malformed input with exact messages,
  sticky failure, no scoring while a query is outstanding, and closing after
  finish.
- **The worked program.** It meets the predictions on seeded games.

`npm run test:student-mutations` applies 14 mutations to the challenger. Each
must be caught by its named owning assertion. The evidence is in
`docs/evidence/student-challenge-mutations.json` and in each CI run's artifact.
