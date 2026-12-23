# Challenge: forge a tag without the secret

Worksheet for instructors and students. The **Challenge** is the final tab on
the live page. It runs Python in the shared Crypto Lab Worker runner, pinned to
an immutable reviewed commit, and loads the self-hosted runtime only on Run.

## The game

This is the forgery game for a MAC.

1. Each game draws a fresh random secret.
2. The program may call `tag(bytes)` up to 4 times, and `verify((message, tag))`
   up to 32 times, as a server that answers accept or reject would allow.
3. It returns `tuple[bytes, bytes]`. **It wins if the verifier accepts the tag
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
| Same, one candidate per length 8–32, checked with `verify` | Hidden length | 1, using at most 25 of the 32 checks |
| Same program | HMAC | 0: no candidate verifies, and each try (25 candidates and the final answer) is accepted only with probability about 2^−256 |

The worked Python program carries its own SHA-256 compression function. The lab's
length-extension exhibit shows the same glue padding, step by step.

## Run the home-practice kit

From `demos/babel-hash/python/`:

```bash
python3 run_game.py solutions/length_extension.py --mode prefix-known --trials 20
python3 run_game.py solutions/length_extension.py --mode prefix --trials 20
python3 run_game.py solutions/length_extension.py --mode hmac --trials 20
python3 -m unittest discover -s tests -v
```

`run_game.py` runs the program in a separate Python process, as the page runs
it in a separate worker: the program can call only `info`, `tag` and `verify`,
values are copied as on the page, the first broken rule ends the run even when
the program catches the error, and each game may use 4 seconds of the
program's time. The kit's own tests (`python/tests/test_kit.py`) check these
rules; `npm test` runs them.

The shared JSON fixture is reproduced independently by browser JavaScript and
Python. No browser keys, random state, or results are included in shared links;
the URL fragment contains only student source and imported code never auto-runs.

## How the checker is tested

`demos/babel-hash/src/__tests__/forge-challenge.test.ts` covers the following:

- **The tags.** They are SHA-256(secret ‖ m) or HMAC-SHA-256, checked
  independently against `node:crypto`.
- **The secret.** Every game draws a new one with `crypto.getRandomValues`.
- **The secret length.** It is uniform by rejection, and hidden unless the
  exercise publishes it.
- **The outcome.** Each of the three results has its own title.
- **Scoring.** A game is won only by a valid tag on a message that was never
  tagged.
- **`verify`.** It answers the true verdict.
- **The rules.** Tag and verify limits, message and tag sizes, malformed input with exact messages,
  sticky failure, no scoring while a query is outstanding, and closing after
  finish.
- **The worked program.** It meets the predictions on seeded games.

`npm run test:student-mutations` applies 20 mutations to the challenger. Each
must be caught by its named owning assertion. The evidence is in
`docs/evidence/student-challenge-mutations.json` and in each CI run's artifact.

## Further reading

- FIPS 180-4 defines SHA-256 preprocessing and compression: [doi:10.6028/nist.fips.180-4](https://doi.org/10.6028/nist.fips.180-4).
- FIPS 202 defines SHA3-256 and its sponge parameters: [doi:10.6028/nist.fips.202](https://doi.org/10.6028/nist.fips.202).
- Dodis, Ristenpart, and Shrimpton isolate the secret-prefix extension problem: [doi:10.1007/978-3-642-01001-9_22](https://doi.org/10.1007/978-3-642-01001-9_22).
- Bellare analyzes the security boundary supplied by NMAC/HMAC: [doi:10.1007/s00145-014-9185-x](https://doi.org/10.1007/s00145-014-9185-x).
- Li et al. report reduced-step SHA-2 collision results, kept distinct here from full SHA-256: [ePrint 2026/1120 (no DOI)](https://eprint.iacr.org/2026/1120).
