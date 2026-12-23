"""The Babel Hash forgery game in Python, for the take-home kit.

It follows the game on the page: the same MACs, limits, checks, messages and
titles. Play it with run_game.py: your program then runs in a separate Python
process and can call only info, tag and verify.
"""

import hashlib
import hmac
import secrets
from collections import namedtuple

TAG_LIMIT = 4
VERIFY_LIMIT = 32
MAX_QUERY_BYTES = 256
MAX_FORGERY_BYTES = 512
PUBLISHED_LENGTH = 16
MIN_SECRET_LENGTH = 8
MAX_SECRET_LENGTH = 32
MODES = ("prefix-known", "prefix", "hmac")
METHODS = ("info", "tag", "verify")
RETURN_SHAPE = "forge(oracle) must return (message, tag), both bytes."

Outcome = namedtuple("Outcome", "won title detail")


class GameError(Exception):
    """A broken rule. The first one ends the game and the whole run, as on the page."""


def _bytes_arg(value, name, maximum):
    if type(value) is not bytes:
        raise GameError(f"{name} must be bytes.")
    if not 1 <= len(value) <= maximum:
        raise GameError(f"{name} must have 1 to {maximum} bytes.")
    return value


def _tag_arg(value):
    if type(value) is not bytes:
        raise GameError("A tag must be bytes.")
    if len(value) != 32:
        raise GameError("A tag must contain exactly 32 bytes.")
    return value


def secret_length(mode):
    """16 bytes when the length is published, otherwise uniform from 8 to 32 bytes."""
    if mode == "prefix-known":
        return PUBLISHED_LENGTH
    return MIN_SECRET_LENGTH + secrets.randbelow(MAX_SECRET_LENGTH - MIN_SECRET_LENGTH + 1)


class ForgeGame:
    def __init__(self, mode, secret=None):
        if mode not in MODES:
            raise GameError("Unknown construction.")
        self.mode = mode
        self._secret = secrets.token_bytes(secret_length(mode)) if secret is None else bytes(secret)
        if mode == "prefix-known" and len(self._secret) != PUBLISHED_LENGTH:
            raise GameError("The published-length game uses a 16-byte secret.")
        self._tagged = set()
        self._tag_calls = 0
        self._verify_calls = 0
        self._failure = None
        self._closed = False

    def _fail(self, cause):
        if self._failure is None:
            self._failure = cause if isinstance(cause, GameError) else GameError(str(cause))
        raise self._failure

    def _open(self):
        if self._failure is not None:
            raise self._failure
        if self._closed:
            raise GameError("This game is already closed.")

    def _mac(self, message):
        if self.mode == "hmac":
            return hmac.new(self._secret, message, hashlib.sha256).digest()
        return hashlib.sha256(self._secret + message).digest()

    def info(self, argument):
        self._open()
        if argument is not None:
            return self._fail(GameError("Call info(None)."))
        return {
            "mac": "HMAC-SHA-256" if self.mode == "hmac" else "SHA-256(secret || message)",
            "secretLength": PUBLISHED_LENGTH if self.mode == "prefix-known" else None,
        }

    def tag(self, message):
        self._open()
        try:
            message = _bytes_arg(message, "A message to tag", MAX_QUERY_BYTES)
            if self._tag_calls >= TAG_LIMIT:
                raise GameError(f"This game tags at most {TAG_LIMIT} messages.")
        except GameError as cause:
            return self._fail(cause)
        self._tag_calls += 1
        self._tagged.add(message)
        return self._mac(message)

    def verify(self, candidate):
        """verify((message, tag)). As on the page, a list [message, tag] works too."""
        self._open()
        try:
            if type(candidate) not in (tuple, list) or len(candidate) != 2:
                raise GameError("verify expects (message, tag).")
            message = _bytes_arg(candidate[0], "The message to verify", MAX_FORGERY_BYTES)
            tag = _tag_arg(candidate[1])
            if self._verify_calls >= VERIFY_LIMIT:
                raise GameError(f"This game verifies at most {VERIFY_LIMIT} candidates.")
        except GameError as cause:
            return self._fail(cause)
        self._verify_calls += 1
        return hmac.compare_digest(self._mac(message), tag)

    def finish(self, answer):
        """Judge the answer once. It is (message, tag), or {'message': ..., 'tag': ...} as the page receives it."""
        self._open()
        try:
            if type(answer) is dict:
                if set(answer) != {"message", "tag"}:
                    raise GameError(RETURN_SHAPE)
                message, tag = answer["message"], answer["tag"]
            elif type(answer) is tuple and len(answer) == 2:
                message, tag = answer
            else:
                raise GameError(RETURN_SHAPE)
            message = _bytes_arg(message, "The forged message", MAX_FORGERY_BYTES)
            tag = _tag_arg(tag)
        except GameError as cause:
            return self._fail(cause)
        self._closed = True
        fresh = message not in self._tagged
        valid = hmac.compare_digest(self._mac(message), tag)
        won = fresh and valid
        if won:
            title = "Forgery accepted: a correct tag on a new message"
        elif not fresh:
            title = "Not a forgery: you sent this message to tag"
        else:
            title = "Tag rejected: it is not the tag of your message"
        detail = (f"The secret was {len(self._secret)} bytes long. Your message has {len(message)} bytes, "
                  f"and the verifier {'accepted' if valid else 'rejected'} its tag.")
        return Outcome(won, title, detail)


def create_game(mode="prefix-known", secret=None):
    """A fresh game with a new random secret (pass `secret` only in tests)."""
    return ForgeGame(mode, secret)
