"""Native mirror of the Babel Hash prefix-MAC and HMAC forgery games."""

import hashlib
import hmac
import secrets

TAG_LIMIT = 4
VERIFY_LIMIT = 32
MAX_QUERY_BYTES = 256
MAX_FORGERY_BYTES = 512
MODES = ("prefix-known", "prefix", "hmac")


class GameError(Exception):
    pass


def _strict_bytes(value, name, maximum):
    if type(value) is not bytes:
        raise GameError(f"{name} must be bytes")
    if not 1 <= len(value) <= maximum:
        raise GameError(f"{name} must have 1 to {maximum} bytes")
    return value


def _tag(value):
    if type(value) is not bytes or len(value) != 32:
        raise GameError("a tag must contain exactly 32 bytes")
    return value


class ForgeGame:
    def __init__(self, mode, secret=None):
        if mode not in MODES:
            raise GameError("unknown construction")
        self.mode = mode
        length = 16 if mode == "prefix-known" else 8 + secrets.randbelow(25)
        self._secret = secrets.token_bytes(length) if secret is None else bytes(secret)
        if mode == "prefix-known" and len(self._secret) != 16:
            raise GameError("published-length fixtures use a 16-byte secret")
        self._tagged = set()
        self._tag_calls = 0
        self._verify_calls = 0
        self._failure = None
        self._closed = False

    def _fail(self, cause):
        if self._failure is None:
            self._failure = cause if isinstance(cause, Exception) else GameError("oracle failed")
        raise self._failure

    def _open(self):
        if self._failure is not None:
            raise self._failure
        if self._closed:
            raise GameError("this game has ended")

    def _mac(self, message):
        if self.mode == "hmac":
            return hmac.new(self._secret, message, hashlib.sha256).digest()
        return hashlib.sha256(self._secret + message).digest()

    def info(self, argument):
        self._open()
        if argument is not None:
            return self._fail(GameError("call info(None)"))
        return {
            "mac": "HMAC-SHA-256" if self.mode == "hmac" else "SHA-256(secret || message)",
            "secretLength": 16 if self.mode == "prefix-known" else None,
        }

    def tag(self, message):
        self._open()
        try:
            message = _strict_bytes(message, "a message to tag", MAX_QUERY_BYTES)
            if self._tag_calls >= TAG_LIMIT:
                raise GameError(f"this game tags at most {TAG_LIMIT} messages")
            self._tag_calls += 1
            self._tagged.add(message)
            return self._mac(message)
        except Exception as cause:
            return self._fail(cause)

    def verify(self, candidate):
        self._open()
        try:
            if type(candidate) is not tuple or len(candidate) != 2:
                raise GameError("verify expects (message, tag)")
            message = _strict_bytes(candidate[0], "the message to verify", MAX_FORGERY_BYTES)
            tag = _tag(candidate[1])
            if self._verify_calls >= VERIFY_LIMIT:
                raise GameError(f"this game verifies at most {VERIFY_LIMIT} candidates")
            self._verify_calls += 1
            return hmac.compare_digest(self._mac(message), tag)
        except Exception as cause:
            return self._fail(cause)

    def finish(self, result):
        self._open()
        if type(result) is not tuple or len(result) != 2:
            raise GameError("forge(oracle) must return tuple[bytes, bytes]")
        message = _strict_bytes(result[0], "the forged message", MAX_FORGERY_BYTES)
        tag = _tag(result[1])
        self._closed = True
        fresh = message not in self._tagged
        valid = hmac.compare_digest(self._mac(message), tag)
        return fresh and valid


def create_game(mode="prefix-known", secret=None):
    return ForgeGame(mode, secret)
