import hashlib
import hmac
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from oracle import GameError, TAG_LIMIT, VERIFY_LIMIT, create_game
from run_game import load_program


class KitTests(unittest.TestCase):
    def test_fixture_matches_independent_standard_library_implementations(self):
        fixture = json.loads((ROOT / "fixtures/mac-vectors.json").read_text(encoding="utf-8"))
        secret = bytes.fromhex(fixture["secret"])
        message = bytes.fromhex(fixture["message"])
        self.assertEqual(hashlib.sha256(secret + message).hexdigest(), fixture["prefix_tag"])
        self.assertEqual(hmac.new(secret, message, hashlib.sha256).hexdigest(), fixture["hmac_tag"])
        self.assertEqual(create_game("prefix-known", secret).tag(message).hex(), fixture["prefix_tag"])
        self.assertEqual(create_game("hmac", secret).tag(message).hex(), fixture["hmac_tag"])

    def test_solution_forges_both_prefix_modes_and_loses_to_hmac(self):
        instantiate = load_program(ROOT / "solutions/length_extension.py")
        secret = bytes(range(16))
        for mode, expected in (("prefix-known", True), ("prefix", True), ("hmac", False)):
            game = create_game(mode, secret)
            self.assertEqual(game.finish(instantiate()(game)), expected)

    def test_replay_is_not_a_forgery_and_a_fresh_valid_pair_wins(self):
        secret = bytes(range(16))
        replay = create_game("prefix-known", secret)
        message = b"message"
        tag = replay.tag(message)
        self.assertFalse(replay.finish((message, tag)))
        fresh = create_game("prefix-known", secret)
        other = b"other"
        self.assertTrue(fresh.finish((other, hashlib.sha256(secret + other).digest())))

    def test_limits_and_errors_are_sticky(self):
        game = create_game("prefix", bytes(range(16)))
        for index in range(TAG_LIMIT):
            game.tag(bytes([index]))
        with self.assertRaisesRegex(GameError, "tags at most"):
            game.tag(b"extra")
        with self.assertRaisesRegex(GameError, "tags at most"):
            game.info(None)
        verify = create_game("prefix", bytes(range(16)))
        for _ in range(VERIFY_LIMIT):
            verify.verify((b"m", bytes(32)))
        with self.assertRaisesRegex(GameError, "verifies at most"):
            verify.verify((b"m", bytes(32)))

    def test_return_and_verify_schemas_fail_closed(self):
        game = create_game("prefix-known", bytes(range(16)))
        with self.assertRaisesRegex(GameError, r"tuple\[bytes, bytes\]"):
            game.finish({"message": b"m", "tag": bytes(32)})
        for candidate in ((b"m",), [b"m", bytes(32)], ("m", bytes(32)), (b"m", bytes(31))):
            checked = create_game("prefix", bytes(range(16)))
            with self.assertRaises(GameError):
                checked.verify(candidate)


if __name__ == "__main__":
    unittest.main()
