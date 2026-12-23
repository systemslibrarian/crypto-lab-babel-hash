# crypto-lab-babel-hash

## What It Is

`crypto-lab-babel-hash` is the hash-functions entry in the `crypto-compare` portfolio. The browser demo lives in `demos/babel-hash/`.

## When to Use It

- Understanding three modern 256-bit hash functions side by side: SHA-256 (Merkle–Damgård), SHA3-256 (sponge/Keccak), and BLAKE3 (tree).
- Seeing the avalanche effect — how flipping one input bit changes roughly 50% of the output bits.
- Comparing the raw prefix construction `SHA-256(secret || message)` with the standardized HMAC-SHA256 construction for message authentication.
- Do NOT use this as a production hashing library — it is a teaching demo, not a hardened implementation.

## Live Demo

**[systemslibrarian.github.io/crypto-lab-babel-hash](https://systemslibrarian.github.io/crypto-lab-babel-hash/)**

The demo computes SHA-256, SHA3-256, and BLAKE3 over your input and visualizes the avalanche effect, then walks through a length-extension attack against SHA-256 and shows HMAC-SHA256 as the defense.

## What Can Go Wrong

- **Length-extension:** the raw prefix construction `SHA-256(secret || message)` lets an attacker continue from its visible digest without knowing the secret, so that construction is not a safe MAC. This is not a claim that every use of SHA-256 is forgeable.
- **Wrong tool for passwords:** plain hashes are deliberately fast; password storage needs a slow KDF such as bcrypt, scrypt, or Argon2id.
- **Timing leaks:** a secret-dependent early-exit comparison can leak information under a repeatable timing oracle. Delegating HMAC verification to WebCrypto avoids a hand-written string comparison, but the WebCrypto specification does not guarantee constant-time behavior.
- **Over-truncation:** shortening a digest below the needed security level weakens collision and preimage resistance.
- **Hash is not authentication:** compare a fresh digest of the data with an expected digest obtained separately from a trusted or authenticated source. A bare digest does not authenticate the sender. Use a MAC or digital signature when the source must be authenticated.

## Real-World Usage

- SHA-256 underpins TLS certificate signatures and Bitcoin proof-of-work and addresses. Git is the near-miss: its object identifiers are still SHA-1 by default (hardened against SHAttered since Git 2.13), with SHA-256 available as an opt-in repository format (`git init --object-format=sha256`, recorded as `extensions.objectFormat = sha256`). Git no longer calls it experimental — the [Git 2.42 release notes](https://github.com/git/git/blob/v2.42.0/Documentation/RelNotes/2.42.0.txt) (August 2023) "tone down the warning on SHA-256 repositories being an experimental curiosity" — but the current [`git init` documentation](https://git-scm.com/docs/git-init) still states: "At present, there is no interoperability between SHA-256 repositories and SHA-1 repositories."
- HMAC-SHA256 is used by the HS256 algorithm for signed JWTs and by some TLS 1.2 record suites. TLS 1.3 protects application records with AEAD. [RFC 7518 §3.2](https://www.rfc-editor.org/rfc/rfc7518.html#section-3.2) and [RFC 8446 §5.2](https://www.rfc-editor.org/rfc/rfc8446.html#section-5.2).
- SHA3-256 is the NIST-standardized Keccak variant (FIPS 202, August 2015).
- Ethereum's `keccak256` is *not* SHA3-256: it is the original, pre-standardization Keccak-256, which pads with the `0x01` suffix instead of FIPS 202's `0x06` domain separator. Same permutation, different digests for the same input.
- BLAKE3 is used where high-throughput hashing matters, such as content-addressed storage and file-integrity tooling.

**Standards reviewed 15 November 2026:** the Git sentence above previously called the SHA-256 object format "still-experimental". Git 2.42 (21 August 2023) dropped that label while keeping the no-interoperability note, which the `git init` documentation (page last updated for Git 2.54.0) still carries; the [Git 2.51 release notes](https://github.com/git/git/blob/master/Documentation/RelNotes/2.51.0.adoc) record that "flipping the default hash function to SHA-256 at Git 3.0 boundary is planned."

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-babel-hash
cd crypto-lab-babel-hash/demos/babel-hash
npm install
npm run dev
```

## Related Demos

- [crypto-lab-hash-zoo](https://systemslibrarian.github.io/crypto-lab-hash-zoo/) — hash constructions: Merkle–Damgård vs sponge vs tree.
- [crypto-lab-merkle-vault](https://systemslibrarian.github.io/crypto-lab-merkle-vault/) — SHA-256 Merkle trees and inclusion proofs.
- [crypto-lab-collision-vault](https://systemslibrarian.github.io/crypto-lab-collision-vault/) — MD5/SHA-1 collisions and why they broke.
- [crypto-lab-bcrypt-forge](https://systemslibrarian.github.io/crypto-lab-bcrypt-forge/) — password hashing with bcrypt.
- [crypto-lab-kdf-arena](https://systemslibrarian.github.io/crypto-lab-kdf-arena/) — HKDF, PBKDF2, scrypt, and Argon2id compared.

## Hash Functions catalog entry

| Field | Value |
|---|---|
| Algorithms | SHA-256 (FIPS 180-4), SHA3-256 (FIPS 202), BLAKE3 |
| Output size | 256 bits (32 bytes) for all three |
| Constructions | Merkle–Damgård (SHA-256), Sponge / Keccak (SHA3), Tree (BLAKE3) |
| Attack shown | Length extension attack against SHA-256 |
| Defense shown | HMAC-SHA256 |
| Key property | Avalanche effect — ~50% output bits change per input bit flip |

## Why this demo matters

Hash functions are the silent foundation under the rest of the portfolio:

- [`crypto-lab-sphincs-ledger`](https://github.com/systemslibrarian/crypto-lab-sphincs-ledger) — SPHINCS / SLH-DSA reduces to hash security assumptions.
- [`crypto-lab-ratchet-wire`](https://github.com/systemslibrarian/crypto-lab-ratchet-wire) — HKDF-SHA256 drives every Double Ratchet step.
- [`crypto-lab-iron-serpent`](https://github.com/systemslibrarian/crypto-lab-iron-serpent) — HMAC-SHA256 authenticates each ciphertext, which is why this demo shows HMAC instead of bare SHA-256.
- [`crypto-lab-dead-sea-cipher`](https://github.com/systemslibrarian/crypto-lab-dead-sea-cipher) — authenticated encryption depends on strong integrity primitives in the same historical arc.

## Repository Layout

The browser demo source lives in `demos/babel-hash/`. To run it directly:

```bash
cd demos/babel-hash
npm install
npm run dev
```

See [`demos/babel-hash/README.md`](./demos/babel-hash/README.md) for the full walkthrough, references, and implementation notes.

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*

## Publishing a reviewed revision

The existing `.github/workflows/pages.yml` publishes GitHub Pages after lint,
type checking, unit tests, build and the full browser/claims/accessibility suite.
From an authenticated GitHub CLI, `npm run deploy` in `demos/babel-hash` requests
that workflow on the pushed, reviewed `main` branch. It does not upload local
files. A successful request means the run was queued; inspect its gates, Pages
deployment and live site before calling the revision published. The redundant
`gh-pages` publisher and its vulnerable `braces` dependency chain were removed.

Use Node 24 (at least 24.15) for the current jsdom runtime. CI installs the locked
dependency graph with `npm ci`. The locked native TypeScript 7 compiler runs
`tsc` for the build and CI type check. ESLint imports the TypeScript 6 JavaScript API through Microsoft's
[official side-by-side aliases](https://devblogs.microsoft.com/typescript/announcing-typescript-7-0/#running-side-by-side-with-typescript-60):
`@typescript/native` is native 7.0.2, and `typescript` is the compatibility
wrapper 6.0.2 exposing the locked 6.0.3 API. `tsc6` is available for API-based
tools; it is not the build compiler. The Node ambient types required by the
included publish-request tests are explicit because TypeScript 7 no longer
includes all installed ambient packages by default. `npm run test:tooling`
checks both compiler identities, all 23 previously resolved lint scopes, and
real compiler/lint rejection controls without relaxing existing checks.

## Reduced-round research context

The live demo links [2026/232](https://eprint.iacr.org/2026/232) and [2026/1120](https://eprint.iacr.org/2026/1120), distinguishes reported reduced-round results from standard full-round SHA-2, and identifies the September result as a preprint. This lab does not verify the pair itself; the linked Collision Vault exhibit now provides that execution under explicit conventions.

The supplied 36-step SHA-256 Table 2 pair is now verified in [Collision Vault](https://systemslibrarian.github.io/crypto-lab-collision-vault/#sha2-pair-verifier), with exact IV/step/padding conventions, mutation controls and full SHA-256 contrast. This lab still computes its own full-round hashes and does not execute the paper attack.

## Challenge

Students write their own length-extension attack in Python using
`forge(oracle) -> tuple[bytes, bytes]`, in the shared Crypto Lab runner pinned
to an immutable reviewed commit. Each game draws a fresh secret; the program
wins only with a raw 32-byte tag the verifier accepts on a message it never had
tagged. The browser loads the self-hosted Pyodide runtime only on the first run.

- **SHA-256(secret ‖ message), length published:** resuming the hash from the
  tag forges every game.
- **Length hidden:** trying each of the 25 possible lengths with the verifier
  still forges every game.
- **HMAC-SHA-256 control:** the same program scores 0.

The downloadable dependency-free kit is in `demos/babel-hash/python/`. The
game, predictions, fixtures, source list, and checker's 20 tested mutations are
in [docs/attack-challenge.md](docs/attack-challenge.md).

## Primary Sources

The live Further reading section and the [demo README](./demos/babel-hash/README.md#further-reading)
list the same eight sources by exhibit, both written from `demos/babel-hash/src/reading.json`: FIPS 180-4 ([doi:10.6028/nist.fips.180-4](https://doi.org/10.6028/nist.fips.180-4)), FIPS 202 ([doi:10.6028/nist.fips.202](https://doi.org/10.6028/nist.fips.202)), Preneel–van Oorschot ([doi:10.1007/3-540-44750-4_1](https://doi.org/10.1007/3-540-44750-4_1)), Dodis–Ristenpart–Shrimpton ([doi:10.1007/978-3-642-01001-9_22](https://doi.org/10.1007/978-3-642-01001-9_22)), Bellare ([doi:10.1007/s00145-014-9185-x](https://doi.org/10.1007/s00145-014-9185-x)), Crosby–Wallach–Riedi ([doi:10.1145/1455526.1455530](https://doi.org/10.1145/1455526.1455530)), Zhang et al. ([doi:10.1007/978-3-032-25333-0_4](https://doi.org/10.1007/978-3-032-25333-0_4)), and Li et al. ([ePrint 2026/1120, no DOI](https://eprint.iacr.org/2026/1120)).
