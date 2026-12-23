# Babel Hash Python Challenge kit

Practise the Challenge on your own computer. You need Python 3.10 or newer and
nothing else.

## Start here

Open `starters/forge.py`. Your program defines

```python
def forge(oracle) -> tuple[bytes, bytes]:
```

and returns `(message, tag)`: a message of 1 to 512 bytes and a tag of exactly
32 bytes. Run it with

```bash
python3 run_game.py starters/forge.py --mode prefix-known
```

## The three games

| `--mode` | Page exercise | Tag | Secret |
|---|---|---|---|
| `prefix-known` | Prefix MAC · secret length published | SHA-256(secret \|\| message) | 16 bytes, and `info` says so |
| `prefix` | Prefix MAC · secret length hidden | SHA-256(secret \|\| message) | 8 to 32 bytes, a new random length in each game, never shown |
| `hmac` | Control · HMAC-SHA-256 | HMAC-SHA-256 | 8 to 32 bytes |

Each game draws a new random secret.

## What your program can call

- `oracle.info(None)` returns a dict: `"mac"` is the name of the MAC, and
  `"secretLength"` is 16 in `prefix-known` and `None` in the other two games.
- `oracle.tag(message)` returns the 32-byte tag of a message of 1 to 256 bytes.
  At most 4 calls in a game.
- `oracle.verify((message, tag))` returns `True` or `False`. The message has 1 to
  512 bytes and the tag exactly 32 bytes. At most 32 calls in a game.

## How to win

You win a game when the tag is correct for your message **and** you never sent
that message to `tag`. Returning a message that you sent to `tag` is not a
forgery, even with its correct tag.

These end the game and the whole run with an error, never with a win: a wrong
type or size, a call over a limit (even if your program catches the error), an
error in your program, or more than 4 seconds of your program's time in one
game.

## The same rules as the page

`run_game.py` runs your program in a separate Python process. Your program gets
an `oracle` with `info`, `tag` and `verify` and nothing else; the secret stays in
the other process. Values are copied as the page copies them: a `bytearray`
arrives as `bytes`, `oracle.verify(m, t)` and `oracle.verify([m, t])` mean the
same as `oracle.verify((m, t))`, and `print()` shows its text in your terminal.
The helpers `hex`, `xor`, `blocks`, `concat`, `equal`, `complement` and `fill`
are already in scope, as in the page's editor.

## Run the worked solution and the tests

```bash
python3 run_game.py solutions/length_extension.py --mode prefix-known --trials 20
python3 run_game.py solutions/length_extension.py --mode prefix --trials 20
python3 run_game.py solutions/length_extension.py --mode hmac --trials 20
python3 -m unittest discover -s tests -v
```

The solution continues SHA-256 from the tag. It wins every game in the two
prefix games. Against HMAC the same program wins no game. A run with no wins
shows that this program fails; it does not prove that HMAC is secure.

## What is in the kit

- `starters/forge.py`: the starter, the same as on the page.
- `solutions/length_extension.py`: the worked solution, with comments.
- `oracle.py`: the game in Python, with the page's limits, checks and messages.
- `run_game.py`: plays fresh games and prints the wins and a 95% Wilson interval.
- `fixtures/mac-vectors.json`: one prefix-MAC tag and one HMAC tag, checked by
  the page's tests and by `tests/test_kit.py`.
- `labkit/helpers.py`: the byte helpers, the same file as the page uses.
