#!/usr/bin/env python3
"""Run your forge(oracle) program against fresh Babel Hash games, on your own computer.

    python3 run_game.py starters/forge.py --mode prefix-known
    python3 run_game.py solutions/length_extension.py --mode prefix --trials 20
    python3 run_game.py solutions/length_extension.py --mode hmac --trials 20

As on the page, your program runs in a separate Python process. It gets an
`oracle` with three methods, info, tag and verify, and nothing else: the secret
stays in this process. Each game may use at most 4 seconds of your program's
time. The first broken rule ends the game and the whole run, even when your
program catches the error.
"""

import argparse
import json
import math
import os
import queue
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from labkit import helpers  # noqa: E402

TIME_LIMIT = 4.0     # seconds of your program's time per game, as on the page
START_LIMIT = 60.0   # seconds for the separate Python process to start
METHODS = ("info", "tag", "verify")
ENTRY_POINTS = ("adversary", "forge", "recover", "predict", "build_input", "attack")  # the page's order
SAFE_INT = 2**53 - 1
BYTES_TAG = "__bytes__"


class RunError(Exception):
    """The run stopped: a broken rule, an error in the program, or the time limit."""


# --- values cross between the two processes as JSON, as on the page --------------

def encode(value, depth=0):
    """Python value -> JSON tree; bytes travel as {"__bytes__": hex}."""
    if depth > 8:
        raise RunError("Your result is nested too deeply (more than 8 levels).")
    if value is None or isinstance(value, (bool, str)):
        return value
    if isinstance(value, int):
        if abs(value) > SAFE_INT:
            raise RunError(f"The number {value} is too large to send; send bytes instead, e.g. value.to_bytes(16, 'big').")
        return int(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise RunError("Numbers sent to the lab must be finite.")
        return float(value)
    if isinstance(value, (bytes, bytearray, memoryview)):
        return {BYTES_TAG: bytes(value).hex()}
    if isinstance(value, (list, tuple)):
        return [encode(item, depth + 1) for item in value]
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            if not isinstance(key, str) or key == BYTES_TAG:
                raise RunError(f"Dictionary keys must be plain strings, such as 'message' and 'tag'; got {key!r}.")
            out[str(key)] = encode(item, depth + 1)
        return out
    raise RunError(f"The lab cannot send a value of type {type(value).__name__}. Use bytes, int, str, list or dict.")


def decode(value):
    if isinstance(value, list):
        return [decode(item) for item in value]
    if isinstance(value, dict):
        if set(value) == {BYTES_TAG} and isinstance(value[BYTES_TAG], str):
            return bytes.fromhex(value[BYTES_TAG])
        return {str(key): decode(item) for key, item in value.items()}
    return value


def as_answer(result, entry):
    """What the page's runner does with the returned value before the game judges it."""
    if result is None:
        raise RunError(f"{entry}(oracle) finished without returning anything. End it with: return message, tag")
    if entry == "forge" and isinstance(result, tuple) and len(result) == 2:
        if not all(isinstance(value, bytes) for value in result):
            raise RunError("forge(oracle) must return tuple[bytes, bytes]: (message, tag).")
        result = {"message": result[0], "tag": result[1]}
    return encode(result)


# --- the separate process that runs your program ---------------------------------

def child_main():
    """Run the program once per game; reach the game only through JSON lines."""
    import asyncio
    import inspect
    import io
    import traceback

    # The protocol uses copies of the original stdin and stdout. Your print()
    # goes to the terminal (stderr), and input() reads nothing.
    link_in = os.fdopen(os.dup(0), "r", encoding="utf-8")
    link_out = os.fdopen(os.dup(1), "w", encoding="utf-8")
    os.dup2(2, 1)
    os.dup2(os.open(os.devnull, os.O_RDONLY), 0)
    sys.stdin = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
    sys.stdout = sys.stderr

    def send(message):
        link_out.write(json.dumps(message) + "\n")
        link_out.flush()

    def receive():
        line = link_in.readline()
        if not line:
            raise SystemExit(0)
        return json.loads(line)

    filename = "<your program>"

    def describe(error):
        if isinstance(error, RunError):
            return str(error)[:500]
        line = None
        if isinstance(error, SyntaxError) and error.filename == filename:
            line = error.lineno
        else:
            for frame in reversed(traceback.extract_tb(error.__traceback__)):
                if frame.filename == filename:
                    line = frame.lineno
                    break
        text = f"{type(error).__name__}: {error}"
        if "coroutine" in str(error):
            text += " (an oracle call returns a coroutine: write y = await oracle.f(m))"
        return (f"Line {line}: {text}" if line is not None else text)[:500]

    def play_one(source):
        failures = []
        pending = set()

        def query(name, argument):
            try:
                send({"type": "query", "method": name, "argument": encode(argument)})
                reply = receive()
                if reply.get("type") != "reply":
                    raise SystemExit(0)
                return decode(reply["value"])
            except BaseException as error:
                # Catching a refused call in your program must not score the game.
                failures.append(error)
                raise

        def method(name, asynchronous):
            def call(*args):
                argument = args[0] if len(args) == 1 else list(args)  # oracle.f() sends [], as on the page
                if not asynchronous:
                    return query(name, argument)

                async def complete():
                    try:
                        return query(name, argument)
                    finally:
                        pending.discard(awaitable)

                awaitable = complete()
                pending.add(awaitable)
                return awaitable

            call.__name__ = name
            return staticmethod(call)

        def oracle_for(asynchronous):
            def missing(self, name):
                raise AttributeError(f"The oracle has no method {name!r}. This game offers: {', '.join(METHODS)}.")

            def read_only(self, name, value):
                raise AttributeError("The oracle is read-only.")

            members = {name: method(name, asynchronous) for name in METHODS}
            members.update(__slots__=(), __getattr__=missing, __setattr__=read_only,
                           __dir__=lambda self: list(METHODS), __repr__=lambda self: f"<oracle: {', '.join(METHODS)}>")
            return type("Oracle", (), members)()

        try:
            namespace = {"__name__": "__student__"}
            namespace.update({name: getattr(helpers, name) for name in helpers.__all__})
            exec(compile(source, filename, "exec"), namespace)
            entry = next((name for name in ENTRY_POINTS if callable(namespace.get(name))), None)
            if entry is None:
                raise RunError("Define def forge(oracle) -> tuple[bytes, bytes]: at the top level of your program.")
            program = namespace[entry]
            oracle = oracle_for(inspect.iscoroutinefunction(program))
            namespace["oracle"] = oracle
            result = program(oracle)
            if inspect.isawaitable(result):
                async def wait(awaitable):
                    return await awaitable
                result = asyncio.run(wait(result))
            if failures:
                raise failures[0]
            if pending:
                raise RunError("Await every oracle call before returning your result.")
            return {"type": "done", "ok": True, "result": as_answer(result, entry)}
        except BaseException as error:  # SystemExit and KeyboardInterrupt end the game too
            return {"type": "done", "ok": False, "message": describe(error)}
        finally:
            for awaitable in tuple(pending):
                if inspect.getcoroutinestate(awaitable) == inspect.CORO_CREATED:
                    awaitable.close()

    send({"type": "ready"})
    while True:
        message = receive()
        if message.get("type") != "run":
            return
        send(play_one(message["source"]))


# --- this process: it holds every game ---------------------------------------------

class SeparateProcess:
    """One separate Python process for a run, as the page keeps one Python worker.

    Only method names, arguments, answers and the final result cross between the
    two processes, as JSON. The game and its secret never leave this process.
    """

    def __init__(self, path, time_limit=TIME_LIMIT):
        self.source = Path(path).read_text(encoding="utf-8")
        self.time_limit = time_limit
        self.process = subprocess.Popen(
            [sys.executable, str(HERE / "run_game.py"), "--child"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, cwd=str(HERE),
            text=True, encoding="utf-8", bufsize=1,
        )
        self.lines = queue.Queue()
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()
        if self._next(START_LIMIT, "Python did not start within 60 seconds.").get("type") != "ready":
            self.close()
            raise RunError("The separate Python process did not start correctly.")

    def _read(self):
        for line in self.process.stdout:
            self.lines.put(line)
        self.lines.put(None)

    def _next(self, seconds, late):
        try:
            line = self.lines.get(timeout=max(0.0, seconds))
        except queue.Empty:
            self.close()
            raise RunError(late) from None
        if line is None:
            self.close()
            raise RunError("Your program ended its Python process. Return an answer instead.")
        try:
            message = json.loads(line)
        except ValueError:
            message = None
        if not isinstance(message, dict):
            self.close()
            raise RunError("The Python runner sent an invalid oracle request.")
        return message

    def _send(self, message):
        self.process.stdin.write(json.dumps(message) + "\n")
        self.process.stdin.flush()

    def play_game(self, game):
        """Run the program once against `game` and return the game's Outcome."""
        self._send({"type": "run", "source": self.source})
        late = (f"Student code exceeded its {self.time_limit * 1000:.0f} ms time limit. "
                "The Python process was stopped.")
        left = self.time_limit  # only your program's time counts, not the game's own work
        while True:
            started = time.monotonic()
            message = self._next(left, late)
            left -= time.monotonic() - started
            kind = message.get("type")
            if kind == "query":
                name = message.get("method")
                if name not in METHODS:
                    self.close()
                    raise RunError("Your program asked for an oracle method this game does not have.")
                try:
                    answer = getattr(game, name)(decode(message.get("argument")))
                except Exception as error:  # the game is over at the first broken rule
                    self.close()
                    raise RunError(str(error)) from None
                self._send({"type": "reply", "value": encode(answer)})
            elif kind == "done":
                if not message.get("ok"):
                    self.close()
                    raise RunError(str(message.get("message", "Your program failed.")))
                try:
                    return game.finish(decode(message.get("result")))
                except Exception as error:
                    self.close()
                    raise RunError(str(error)) from None
            else:
                self.close()
                raise RunError("The Python runner sent an invalid oracle request.")

    def close(self):
        if self.process.poll() is None:
            self.process.kill()
        self.process.wait()
        self.reader.join(timeout=5)
        for stream in (self.process.stdin, self.process.stdout):
            try:
                stream.close()
            except OSError:
                pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def wilson(wins, trials):
    """The 95% Wilson interval for the true success rate, as on the page."""
    z = 1.959963984540054
    rate = wins / trials
    scale = 1 + z * z / trials
    center = (rate + z * z / (2 * trials)) / scale
    radius = z * math.sqrt(rate * (1 - rate) / trials + z * z / (4 * trials * trials)) / scale
    return max(0.0, center - radius), min(1.0, center + radius)


def main(argv=None):
    from oracle import MODES, create_game

    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("program", help="the Python file with your forge(oracle)")
    parser.add_argument("--mode", choices=MODES, default="prefix-known",
                        help="prefix-known (length published), prefix (length hidden) or hmac (the control)")
    parser.add_argument("--trials", type=int, default=20, help="how many fresh games to play, 1 to 1000 (default 20)")
    args = parser.parse_args(argv)
    if not 1 <= args.trials <= 1000:
        parser.error("--trials must be from 1 to 1000")
    wins = 0
    try:
        with SeparateProcess(args.program) as program:
            for number in range(1, args.trials + 1):
                outcome = program.play_game(create_game(args.mode))
                wins += bool(outcome.won)
                if args.trials <= 20:
                    print(f"game {number}: {'WIN ' if outcome.won else 'loss'}  {outcome.title}. {outcome.detail}")
    except RunError as error:
        print(f"RUN DID NOT COMPLETE: {error}")
        return 1
    low, high = wilson(wins, args.trials)
    print(f"{wins}/{args.trials} fresh-message forgeries accepted; success {wins / args.trials:.4f}")
    print(f"Wilson 95% success interval {low:.4f} to {high:.4f}")
    print(f"Mode {args.mode}; every game drew a fresh secret. A sample is not a proof.")
    return 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--child"]:
        child_main()
        sys.exit(0)
    sys.exit(main())
