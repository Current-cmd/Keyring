"""Run a command with secrets injected as environment variables, then scrub output.

Robust against commands that background or daemonize children (red-team/verifier
finding): output is read by threads with a hard cap, the whole process group is
killed on timeout, and we never wait on pipes held open by escaped children.
"""

from __future__ import annotations

import os
import select
import signal
import subprocess
import sys
import threading
import time
from dataclasses import dataclass

from .execenv import build_env
from .scrub import Scrubber

MAX_OUTPUT = 100_000  # chars per stream returned to Claude
READ_CAP = 4 * MAX_OUTPUT  # bytes kept in memory per stream before dropping
DEFAULT_TIMEOUT = 120
MAX_TIMEOUT = 900
PIPE_GRACE = 2.0  # seconds to wait for pipes after the main process exits


@dataclass
class RunResult:
    exit_code: int | None
    stdout: str
    stderr: str
    duration_s: float
    timed_out: bool
    truncated: bool
    redactions: int = 0


class RunnerError(Exception):
    pass


def _clip(s: str) -> tuple[str, bool]:
    if len(s) <= MAX_OUTPUT:
        return s, False
    half = MAX_OUTPUT // 2
    return s[:half] + f"\n...[{len(s) - MAX_OUTPUT} chars truncated]...\n" + s[-half:], True


def _reader(fd: int, buf: bytearray, dropped: list[int], stop: threading.Event) -> None:
    """select()-based so it can always be told to stop, even if an escaped child
    keeps the pipe open forever."""
    try:
        while not stop.is_set():
            ready, _, _ = select.select([fd], [], [], 0.2)
            if not ready:
                continue
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            room = READ_CAP - len(buf)
            if room > 0:
                buf += chunk[:room]
            if len(chunk) > room:
                dropped[0] += len(chunk) - max(room, 0)
    except (ValueError, OSError):
        pass


def _killpg(pid: int) -> None:
    try:
        os.killpg(pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


def run(command: str, secrets: dict[str, str], cwd: str | None = None,
        timeout: float = DEFAULT_TIMEOUT, *, argv: list[str] | None = None,
        scrub_values: dict[str, str] | None = None, passthrough: list[str] | tuple[str, ...] = (),
        allow_unix_sockets: bool = False) -> RunResult:
    """Run `command` with `secrets` in a minimal environment (see execenv) and scrub the output.

    argv: run this exact argument list with no shell (used for auto-allowed simple commands).
    scrub_values: every value to redact (defaults to `secrets`; the vault passes ALL stored values).
    allow_unix_sockets: skip the seccomp shim that forbids AF_UNIX sockets (ssh-agent users opt in per key)."""
    timeout = max(1, min(float(timeout), MAX_TIMEOUT))
    if cwd and not os.path.isdir(cwd):
        raise RunnerError(f"working directory does not exist: {cwd}")
    env = build_env(secrets, passthrough)
    scrub = Scrubber(scrub_values if scrub_values is not None else secrets)
    target = list(argv) if argv else ["/bin/bash", "-c", command]
    if not allow_unix_sockets:
        target = [sys.executable, "-I", "-m", "claude_vault.seccomp_exec", "--"] + target
    start = time.monotonic()
    try:
        proc = subprocess.Popen(target, cwd=cwd or os.getcwd(), env=env,
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                start_new_session=True)
    except OSError as e:
        raise RunnerError(f"could not start command: {e}") from None

    out_buf, err_buf = bytearray(), bytearray()
    out_drop, err_drop = [0], [0]
    stop = threading.Event()
    readers = [threading.Thread(target=_reader, args=(proc.stdout.fileno(), out_buf, out_drop, stop), daemon=True),
               threading.Thread(target=_reader, args=(proc.stderr.fileno(), err_buf, err_drop, stop), daemon=True)]
    for t in readers:
        t.start()

    timed_out = False
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        _killpg(proc.pid)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
    # children that escaped the group (setsid) may still hold the pipes: don't wait forever
    deadline = time.monotonic() + PIPE_GRACE
    for t in readers:
        t.join(timeout=max(0.0, deadline - time.monotonic()))
    if any(t.is_alive() for t in readers):
        _killpg(proc.pid)
    stop.set()
    for t in readers:
        t.join(timeout=1)
    for s in (proc.stdout, proc.stderr):
        try:
            s.close()
        except OSError:
            pass
    duration = time.monotonic() - start

    def finish(buf: bytearray, dropped: int) -> tuple[str, bool]:
        text = scrub(buf.decode(errors="replace"))
        if dropped:
            # the read cap may have cut a secret in half: drop a tail as long as the
            # longest redaction variant so no fragment survives
            text = text[: max(0, len(text) - scrub.max_len)] + f"\n...[{dropped} more bytes dropped]"
        return _clip(text)

    out, t1 = finish(out_buf, out_drop[0])
    err, t2 = finish(err_buf, err_drop[0])
    return RunResult(
        exit_code=None if timed_out else proc.returncode,
        stdout=out,
        stderr=err,
        duration_s=round(duration, 3),
        timed_out=timed_out,
        truncated=t1 or t2 or out_drop[0] > 0 or err_drop[0] > 0,
        redactions=scrub.hits,
    )
