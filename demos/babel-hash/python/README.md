# Babel Hash Python Challenge kit

Write `def forge(oracle) -> tuple[bytes, bytes]:` and return a fresh message
and its 32-byte tag. The game exposes:

- `oracle.info(None)`, which names the MAC and publishes the secret length only
  in the first exercise;
- `oracle.tag(message)`, for at most four messages of 1–256 bytes;
- `oracle.verify((message, tag))`, for at most 32 candidates.

Each trial samples a fresh secret. The hidden-length prefix MAC and HMAC use a
uniform secret length from 8 through 32 bytes; the published-length prefix MAC
uses 16 bytes. A submitted message that was tagged is a replay and cannot win.

Run the included solution and the independent fixture tests with only the
Python standard library:

```bash
python3 run_game.py solutions/length_extension.py --mode prefix-known --trials 20
python3 run_game.py solutions/length_extension.py --mode prefix --trials 20
python3 run_game.py solutions/length_extension.py --mode hmac --trials 20
python3 -m unittest discover -s tests -v
```

The solution resumes SHA-256 from the published prefix-MAC tag. It wins the two
prefix games and applies the same program to HMAC as a control. A finite HMAC
run with no wins demonstrates only that this program failed in these games; it
is not a security proof.
