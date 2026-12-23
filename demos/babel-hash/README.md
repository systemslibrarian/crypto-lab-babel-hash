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
npm test                                      # 53 unit tests; one of them runs the kit tests below
python3 -m unittest discover -s python/tests -v  # 14 kit tests
npm run test:tooling                          # repository/toolchain controls
npm run reading:check                         # README and page lists match src/reading.json, src/related.json
npm run build                                 # reading:check, TypeScript and production Vite build
npm run test:a11y                             # 34 production-browser tests
npm run test:student-mutations                # 20 Challenge mutations
```

The browser suite covers the production build, game claims, legacy deep links, lazy Pyodide loading, timeout recovery, sharing, Further reading, and axe scans at desktop and narrow viewports.

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-babel-hash.git
cd crypto-lab-babel-hash/demos/babel-hash
npm install
npm run dev
```

No environment variables are required for local development.

## Further Reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Exhibit 1 — avalanche and constructions, Exhibit 2 — length extension, Challenge.** National Institute of Standards and Technology (US), “Secure hash standard,” Federal Information Processing Standards Publication 180-4, 2015. [doi:10.6028/nist.fips.180-4](https://doi.org/10.6028/nist.fips.180-4). Exhibit 1 — avalanche and constructions: Sections 5–6 specify the padding, schedule and compression steps behind the SHA-256 bit-diffusion display. Exhibit 2 — length extension: The padding and preprocessing sections specify the strengthened padding that the forged message reconstructs. Challenge: Defines the SHA-256 padding and the hash value, which is the final hash state. The forgery in this Challenge continues from that state.
- **Exhibit 1 — avalanche and constructions.** National Institute of Standards and Technology (US), “SHA-3 standard: Permutation-based hash and extendable-output functions,” Federal Information Processing Standards Publication 202, 2015. [doi:10.6028/nist.fips.202](https://doi.org/10.6028/nist.fips.202). Exhibit 1 — avalanche and constructions: Algorithm 8 and Sections 5–6 define SHA3-256’s sponge parameters and domain suffix used by the comparison.
- **Exhibit 2 — length extension, Challenge.** Bart Preneel and Paul C. van Oorschot, “MDx-MAC and Building Fast MACs from Hash Functions,” Advances in Cryptology — CRYPTO ’95, Lecture Notes in Computer Science, vol. 963, 1995, pp. 1–14. [doi:10.1007/3-540-44750-4_1](https://doi.org/10.1007/3-540-44750-4_1). Exhibit 2 — length extension: Shows that the secret-prefix, secret-suffix and envelope methods of building a MAC from a hash function are unsatisfactory, and describes a forgery attack that applies to all iterated MACs. Challenge: The secret-prefix method it examines is the SHA-256(secret || message) tag of the two prefix-MAC games.
- **Exhibit 2 — length extension, Challenge.** Yevgeniy Dodis, Thomas Ristenpart and Thomas Shrimpton, “Salvaging Merkle-Damgård for Practical Applications,” Lecture Notes in Computer Science, 2009, pp. 371–388. [doi:10.1007/978-3-642-01001-9_22](https://doi.org/10.1007/978-3-642-01001-9_22). Exhibit 2 — length extension: The introduction isolates the secret-prefix extension problem and distinguishes it from collision resistance. Challenge: Discusses the secret-prefix construction, hash(secret || message), that the two SHA-256 games use.
- **Exhibit 3 — HMAC control, Challenge.** Mihir Bellare, “New Proofs for NMAC and HMAC: Security without Collision Resistance,” Journal of Cryptology, 28(4), 2015, pp. 844–878. [doi:10.1007/s00145-014-9185-x](https://doi.org/10.1007/s00145-014-9185-x). Exhibit 3 — HMAC control: Section 1 and the security analyses explain the nested keyed construction and the conditional scope of its guarantee. Challenge: Gives the security result for HMAC that makes it the control here. A run with no wins shows only that this program fails; it is not a proof.
- **Exhibit 3 — HMAC control.** Scott A. Crosby, Dan S. Wallach and Rudolf H. Riedi, “Opportunities and Limits of Remote Timing Attacks,” ACM Transactions on Information and System Security, 12(3), 2009, pp. 1–29. [doi:10.1145/1455526.1455530](https://doi.org/10.1145/1455526.1455530). Exhibit 3 — HMAC control: Measures how precisely an attacker can time a server’s responses: 15–100 μs across the Internet and as good as 100 ns over a local network. This tab’s rule that tag verification must avoid secret-dependent early exits guards against that kind of repeatable timing oracle.
- **Reduced-step SHA-2 research.** Zhuolong Zhang, Muzhou Li, Lei Gao and Meiqin Wang, “Collision Attacks on SHA-256 up to 37 Steps with Improved Trail Search,” Advances in Cryptology – EUROCRYPT 2026, Lecture Notes in Computer Science, 2026, pp. 91–120. [doi:10.1007/978-3-032-25333-0_4](https://doi.org/10.1007/978-3-032-25333-0_4). Reduced-step SHA-2 research: The published EUROCRYPT 2026 paper behind this block’s 37-step SHA-256 collision attacks, reached with an improved trail search. Full SHA-256 has 64 steps, so the result is not a full-round collision.
- **Reduced-step SHA-2 research.** Yingxin Li, Zhuolong Zhang, Muzhou Li, Fukang Liu, Haifeng Qian and Jinwei Zhu, “Pushing Collision Attacks on SHA-2 to 39 Steps,” Cryptology ePrint Archive, Report 2026/1120, 2026. [Official source (no DOI)](https://eprint.iacr.org/2026/1120). Reduced-step SHA-2 research: The introduction, comparison table and attack-analysis sections separate the reduced-step work factors from the supplied 36-step pair and from full SHA-256.

<!-- END GENERATED FURTHER READING -->

## Related Demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Hash Zoo](https://systemslibrarian.github.io/crypto-lab-hash-zoo/)
- [Merkle Vault](https://systemslibrarian.github.io/crypto-lab-merkle-vault/)
- [Collision Vault](https://systemslibrarian.github.io/crypto-lab-collision-vault/)
- [Bcrypt Forge](https://systemslibrarian.github.io/crypto-lab-bcrypt-forge/)
- [KDF Arena](https://systemslibrarian.github.io/crypto-lab-kdf-arena/)

<!-- END GENERATED RELATED DEMOS -->

## Part of the Crypto-Lab Suite

This demo is one entry in the broader Crypto-Lab collection at https://systemslibrarian.github.io/crypto-lab/.

---

*So whether you eat or drink or whatever you do, do it all for the glory of God. — 1 Corinthians 10:31*
