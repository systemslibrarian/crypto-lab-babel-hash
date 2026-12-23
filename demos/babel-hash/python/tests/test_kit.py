import hashlib
import hmac
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from oracle import (  # noqa: E402
    MAX_FORGERY_BYTES, MAX_QUERY_BYTES, TAG_LIMIT, VERIFY_LIMIT, GameError, create_game, secret_length,
)
from run_game import RunError, SeparateProcess  # noqa: E402

SECRET = bytes(range(16))
_TEMPORARY = []
WON = "Forgery accepted: a correct tag on a new message"
REPLAY = "Not a forgery: you sent this message to tag"
REJECTED = "Tag rejected: it is not the tag of your message"


def program(text):
    """Write a student program to a temporary file and return its path."""
    handle = tempfile.NamedTemporaryFile("w", suffix=".py", delete=False, encoding="utf-8")
    handle.write(text)
    handle.close()
    _TEMPORARY.append(handle.name)
    return handle.name


def tearDownModule():
    for path in _TEMPORARY:
        Path(path).unlink(missing_ok=True)


def play(path, mode, games=1, secret=None, time_limit=4.0):
    with SeparateProcess(path, time_limit=time_limit) as runner:
        return [runner.play_game(create_game(mode, secret)) for _ in range(games)]


class FixtureTests(unittest.TestCase):
    def test_fixture_matches_independent_standard_library_implementations(self):
        fixture = json.loads((ROOT / "fixtures/mac-vectors.json").read_text(encoding="utf-8"))
        secret = bytes.fromhex(fixture["secret"])
        message = bytes.fromhex(fixture["message"])
        self.assertEqual(hashlib.sha256(secret + message).hexdigest(), fixture["prefix_tag"])
        self.assertEqual(hmac.new(secret, message, hashlib.sha256).hexdigest(), fixture["hmac_tag"])
        self.assertEqual(create_game("prefix-known", secret).tag(message).hex(), fixture["prefix_tag"])
        self.assertEqual(create_game("hmac", secret).tag(message).hex(), fixture["hmac_tag"])


class GameTests(unittest.TestCase):
    def test_every_game_draws_a_fresh_secret_of_the_stated_length(self):
        self.assertEqual({secret_length("prefix-known") for _ in range(50)}, {16})
        self.assertEqual({len(create_game("prefix-known")._secret) for _ in range(20)}, {16})
        lengths = {secret_length(mode) for mode in ("prefix", "hmac") for _ in range(2000)}
        self.assertEqual(lengths, set(range(8, 33)))
        tags = {create_game("prefix-known").tag(b"same message") for _ in range(20)}
        self.assertEqual(len(tags), 20)

    def test_info_names_the_mac_and_publishes_the_length_only_in_the_first_game(self):
        self.assertEqual(create_game("prefix-known").info(None), {"mac": "SHA-256(secret || message)", "secretLength": 16})
        self.assertEqual(create_game("prefix").info(None), {"mac": "SHA-256(secret || message)", "secretLength": None})
        self.assertEqual(create_game("hmac").info(None), {"mac": "HMAC-SHA-256", "secretLength": None})
        with self.assertRaisesRegex(GameError, r"Call info\(None\)\."):
            create_game("prefix").info([])

    def test_a_win_needs_a_new_message_and_a_correct_tag(self):
        replay = create_game("prefix-known", SECRET)
        tag = replay.tag(b"message")
        outcome = replay.finish((b"message", tag))
        self.assertEqual((outcome.won, outcome.title), (False, REPLAY))
        fresh = create_game("prefix-known", SECRET)
        outcome = fresh.finish((b"other", hashlib.sha256(SECRET + b"other").digest()))
        self.assertEqual((outcome.won, outcome.title), (True, WON))
        self.assertEqual(outcome.detail, "The secret was 16 bytes long. Your message has 5 bytes, and the verifier accepted its tag.")
        wrong = create_game("prefix-known", SECRET)
        outcome = wrong.finish((b"other", bytes(32)))
        self.assertEqual((outcome.won, outcome.title), (False, REJECTED))
        control = create_game("hmac", SECRET)
        outcome = control.finish((b"other", hashlib.sha256(SECRET + b"other").digest()))
        self.assertFalse(outcome.won)

    def test_limits_and_errors_are_sticky(self):
        game = create_game("prefix", SECRET)
        for index in range(TAG_LIMIT):
            game.tag(bytes([index]))
        with self.assertRaisesRegex(GameError, "This game tags at most 4 messages."):
            game.tag(b"extra")
        with self.assertRaisesRegex(GameError, "tags at most"):
            game.info(None)
        verify = create_game("prefix", SECRET)
        for _ in range(VERIFY_LIMIT):
            verify.verify((b"m", bytes(32)))
        with self.assertRaisesRegex(GameError, "This game verifies at most 32 candidates."):
            verify.verify((b"m", bytes(32)))
        closed = create_game("prefix", SECRET)
        closed.finish((b"m", bytes(32)))
        with self.assertRaisesRegex(GameError, "already closed"):
            closed.tag(b"m")

    def test_sizes_and_shapes_are_checked_as_on_the_page(self):
        cases = [
            ("tag", b"", "A message to tag must have 1 to 256 bytes."),
            ("tag", bytes(MAX_QUERY_BYTES + 1), "A message to tag must have 1 to 256 bytes."),
            ("tag", "text", "A message to tag must be bytes."),
            ("verify", (b"m",), r"verify expects \(message, tag\)\."),
            ("verify", {"message": b"m", "tag": bytes(32)}, r"verify expects \(message, tag\)\."),
            ("verify", ("m", bytes(32)), "The message to verify must be bytes."),
            ("verify", (b"m", "t" * 32), "A tag must be bytes."),
            ("verify", (b"m", bytes(31)), "A tag must contain exactly 32 bytes."),
            ("verify", (b"m", bytes(33)), "A tag must contain exactly 32 bytes."),
            ("verify", (bytes(MAX_FORGERY_BYTES + 1), bytes(32)), "The message to verify must have 1 to 512 bytes."),
            ("finish", [b"m", bytes(32)], r"forge\(oracle\) must return \(message, tag\), both bytes\."),
            ("finish", {"message": b"m", "tag": bytes(32), "won": True}, r"must return \(message, tag\)"),
            ("finish", (bytes(MAX_FORGERY_BYTES + 1), bytes(32)), "The forged message must have 1 to 512 bytes."),
            ("finish", (b"m", bytes(31)), "A tag must contain exactly 32 bytes."),
        ]
        for name, argument, message in cases:
            with self.subTest(name=name, argument=repr(argument)[:40]):
                with self.assertRaisesRegex(GameError, message):
                    getattr(create_game("prefix", SECRET), name)(argument)
        # The page reads verify([m, t]) and a returned {'message': m, 'tag': t} too.
        game = create_game("prefix-known", SECRET)
        good = hashlib.sha256(SECRET + b"m").digest()
        self.assertTrue(game.verify([b"m", good]))
        self.assertTrue(game.finish({"message": b"m", "tag": good}).won)


class RunnerTests(unittest.TestCase):
    def test_solution_forges_both_prefix_games_and_loses_to_hmac(self):
        solution = ROOT / "solutions/length_extension.py"
        self.assertTrue(all(outcome.won for outcome in play(solution, "prefix-known", games=5)))
        self.assertTrue(all(outcome.won for outcome in play(solution, "prefix", games=10)))
        self.assertFalse(any(outcome.won for outcome in play(solution, "hmac", games=5)))

    def test_starter_runs_without_error_and_does_not_win(self):
        for mode in ("prefix-known", "prefix", "hmac"):
            with self.subTest(mode=mode):
                outcomes = play(ROOT / "starters/forge.py", mode, games=3)
                self.assertEqual([outcome.won for outcome in outcomes], [False] * 3)

    def test_the_program_sees_only_info_tag_and_verify(self):
        path = program(
            "import gc, sys\n"
            "def forge(oracle):\n"
            "    assert dir(oracle) == ['info', 'tag', 'verify'], dir(oracle)\n"
            "    for name in ('_secret', '_mac', '_tagged', 'finish', 'mode'):\n"
            "        try:\n"
            "            getattr(oracle, name)\n"
            "            raise SystemExit('reached ' + name)\n"
            "        except AttributeError:\n"
            "            pass\n"
            "    games = [o for o in gc.get_objects() if type(o).__name__ == 'ForgeGame'\n"
            "             or (isinstance(o, dict) and isinstance(o.get('_secret'), bytes))]\n"
            "    assert not games and 'oracle' not in sys.modules, 'the game is in this process'\n"
            "    m = b'x'\n"
            "    return m, oracle.tag(m)\n"
        )
        outcome = play(path, "prefix-known")[0]
        self.assertEqual((outcome.won, outcome.title), (False, REPLAY))

    def test_the_search_for_the_game_finds_one_in_its_own_process(self):
        # The check above must be able to see a game: here one is made in the program's own process.
        path = program(
            "import gc\n"
            f"import sys; sys.path.insert(0, {str(ROOT)!r})\n"
            "import oracle as lab\n"
            "def forge(oracle):\n"
            "    mine = lab.create_game('prefix')\n"
            "    games = [o for o in gc.get_objects() if type(o).__name__ == 'ForgeGame']\n"
            "    assert games, 'the search cannot see a game'\n"
            "    return b'x', bytes(32)\n"
        )
        self.assertFalse(play(path, "prefix")[0].won)

    def test_arguments_and_answers_are_read_as_on_the_page(self):
        path = program(
            "def forge(oracle):\n"
            "    m = b'user=guest'\n"
            "    t = oracle.tag(bytearray(m))\n"
            "    assert oracle.verify(m, t) and oracle.verify([m, t]) and oracle.verify((m, t))\n"
            "    return {'message': m, 'tag': t}\n"
        )
        self.assertEqual(play(path, "prefix")[0].title, REPLAY)
        for source, message in (
            ("def forge(oracle):\n    oracle.info()\n    return b'x', bytes(32)\n", r"Call info\(None\)\."),
            ("def forge(oracle):\n    return 'x', bytes(32)\n", r"tuple\[bytes, bytes\]"),
            ("def forge(oracle):\n    return [b'x', bytes(32)]\n", r"must return \(message, tag\)"),
            ("def forge(oracle):\n    pass\n", "without returning anything"),
            ("def forge(oracle):\n    oracle.secret\n", "has no method 'secret'"),
        ):
            with self.subTest(source=source):
                with self.assertRaisesRegex(RunError, message):
                    play(program(source), "prefix-known")

    def test_a_caught_error_still_ends_the_run(self):
        marker = Path(tempfile.mkdtemp()) / "carried-on"
        path = program(
            "def forge(oracle):\n"
            "    m = b'user=guest'\n"
            "    t = oracle.tag(m)\n"
            "    try:\n"
            "        oracle.tag(b'')\n"
            "    except Exception:\n"
            "        pass\n"
            f"    open({str(marker)!r}, 'w').close()\n"
            "    return m + b'!', t\n"
        )
        with self.assertRaisesRegex(RunError, "A message to tag must have 1 to 256 bytes."):
            play(path, "prefix-known", secret=SECRET)
        self.assertFalse(marker.exists(), "the program went on after a refused call")
        marker.parent.rmdir()

    def test_a_program_that_runs_too_long_is_stopped(self):
        path = program("def forge(oracle):\n    while True:\n        pass\n")
        with self.assertRaisesRegex(RunError, "time limit"):
            play(path, "prefix", time_limit=0.5)

    def test_run_game_as_a_command(self):
        done = subprocess.run(
            [sys.executable, str(ROOT / "run_game.py"), "solutions/length_extension.py", "--mode", "prefix", "--trials", "3"],
            cwd=ROOT, capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("3/3 fresh-message forgeries accepted", done.stdout)
        self.assertIn(WON, done.stdout)
        broken = subprocess.run(
            [sys.executable, str(ROOT / "run_game.py"), program("def forge(oracle):\n    return 1\n"), "--trials", "2"],
            cwd=ROOT, capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(broken.returncode, 1)
        self.assertIn("RUN DID NOT COMPLETE", broken.stdout)


if __name__ == "__main__":
    unittest.main()
