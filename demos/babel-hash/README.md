# babel-hash

> **[Live demo →](https://systemslibrarian.github.io/crypto-lab-babel-hash/)**

## What It Is

`babel-hash` is a browser lab for **SHA-256**, **SHA3-256**, **BLAKE3**, and **HMAC-SHA256**. It demonstrates the avalanche effect, shows a practical length extension forgery against bare `SHA-256(secret || message)`, contrasts that failure mode with HMAC, and includes a Python Challenge where students measure their own forgery. These primitives solve integrity and message-authentication problems by producing deterministic tags or digests that are hard to invert or forge. The security model here is symmetric cryptography: unkeyed hash functions for integrity/fingerprinting and keyed HMAC for authentication.

## When to Use It

- Use SHA-256 when you need broad interoperability and established standards support in existing systems.
- Use SHA3-256 when you want a NIST-standardized alternative with a sponge construction and no classic Merkle-Damgard length-extension behavior.
- Use BLAKE3 when throughput matters and you want a modern tree-hash design that performs well in software.
- Use HMAC-SHA256 for API signing or request authentication because keyed MAC construction is the right tool for authenticity and integrity together.
- Do not use bare `hash(secret || message)` for authentication, because this demo shows it can be forged with a length extension attack.

## Live Demo

[Live demo on GitHub Pages](https://systemslibrarian.github.io/crypto-lab-babel-hash/) runs fully in the browser. You can select the algorithm, edit message inputs, flip an exact input bit with the bit-position slider, and — with the *Run one flip per input bit* control — chart the full avalanche distribution to see that the ~50% figure is an average, not a coincidence. In the length-extension walkthrough you set the server's secret yourself, watch the forgery track it, and use *Sweep lengths 1–32* to show that keeping the secret's length private is no defense. The HMAC tab submits the exact forged bytes, including glue padding, to `SubtleCrypto.verify`; WebCrypto defines the boolean result but does not guarantee constant-time behavior. The interface includes tabs for Avalanche, Length extension, HMAC, Comparison, Reduced SHA-2, and Challenge. The comparison panel has a 1 MiB in-browser benchmark (median of several timed runs after a warmup pass). The active tab and your inputs are encoded in the URL, so any particular walkthrough is shareable and reload-safe.

## Exhibits

1. **Avalanche** — flip one input bit and compare SHA-256, SHA3-256, and BLAKE3.
2. **Length extension** — resume SHA-256 from a visible prefix-MAC tag and sweep an unknown secret length.
3. **HMAC control** — submit the same forged bytes to HMAC-SHA256 and observe rejection.
4. **Comparison** — compare construction, output width, length-extension behavior, and measured browser throughput.
5. **Reduced SHA-2** — keep reduced-step collision results separate from standard full-round SHA-256.
6. **Challenge** — implement `forge(oracle) -> tuple[bytes, bytes]` in Python and measure it against two vulnerable prefix-MAC games and an HMAC control.

## Python Challenge kit

Download `babel-hash-python-kit.zip` from the Challenge panel, or work directly in [`python/`](./python/). The kit needs only Python 3.10 or newer. It has the starter, the worked SHA-256 continuation, the shared MAC fixture, the game in Python with the page's limits and messages, and `run_game.py`, which runs the student's program in a separate Python process with a 4-second limit per game, as the page does. Each game draws a fresh secret; a win needs a correct 32-byte tag on a message that the program never sent to `tag`.

## Build & Verify

```bash
npm test                                      # 50 unit tests; one of them runs the kit tests below
python3 -m unittest discover -s python/tests -v  # 14 kit tests
npm run test:tooling                          # repository/toolchain controls
npm run build                                 # TypeScript plus production Vite build
npm run test:a11y                             # 34 production-browser tests
npm run test:student-mutations                # 20 Challenge mutations
```

The browser suite covers the production build, game claims, legacy deep links, lazy Pyodide loading, timeout recovery, sharing, Further reading, and axe scans at desktop and narrow viewports.

## Primary Sources

- **Avalanche and SHA-256:** National Institute of Standards and Technology (US), “Secure hash standard,” FIPS 180-4 (2015), [doi:10.6028/nist.fips.180-4](https://doi.org/10.6028/nist.fips.180-4).
- **Avalanche and SHA3-256:** National Institute of Standards and Technology (US), “SHA-3 standard: Permutation-based hash and extendable-output functions,” FIPS 202 (2015), [doi:10.6028/nist.fips.202](https://doi.org/10.6028/nist.fips.202).
- **Length extension and Challenge:** Y. Dodis, T. Ristenpart, and T. Shrimpton, “Salvaging Merkle-Damgård for Practical Applications,” LNCS (2009), pp. 371–388, [doi:10.1007/978-3-642-01001-9_22](https://doi.org/10.1007/978-3-642-01001-9_22).
- **HMAC control and Challenge:** M. Bellare, “New Proofs for NMAC and HMAC: Security without Collision Resistance,” *Journal of Cryptology* 28(4) (2015), pp. 844–878, [doi:10.1007/s00145-014-9185-x](https://doi.org/10.1007/s00145-014-9185-x).
- **Reduced SHA-2:** Y. Li, Z. Zhang, M. Li, F. Liu, H. Qian, and J. Zhu, “Pushing Collision Attacks on SHA-2 to 39 Steps,” Cryptology ePrint Archive 2026/1120 (2026), [official source (no DOI)](https://eprint.iacr.org/2026/1120).

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-babel-hash.git
cd crypto-lab-babel-hash/demos/babel-hash
npm install
npm run dev
```

No environment variables are required for local development.

## Part of the Crypto-Lab Suite

This demo is one entry in the broader Crypto-Lab collection at https://systemslibrarian.github.io/crypto-lab/.

---

*So whether you eat or drink or whatever you do, do it all for the glory of God. — 1 Corinthians 10:31*
