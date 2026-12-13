"""Append-only, HMAC-chained audit log (JSON lines).

Each entry has ``v=2``, a sequence number ``seq`` (1, 2, 3, ...), ``prev_hash`` and
``hash = HMAC-SHA256(key, prev_hash + canonical_json)``. The HMAC key lives in the
OS keyring, so the chain can't be recomputed by someone who merely edits the file
(red-team finding: a keyless SHA-256 chain could be re-chained from GENESIS).

Truncation (deleting the newest entries) is caught with *anchors*: the daemon
records the head (seq, hash) in ``anchor.json`` and sends it to you on Telegram,
so a log that is shorter than an anchor, or disagrees with it, fails verification.

Limits, stated honestly: a process running as your user that can read the keyring
could still forge entries. The Telegram copy of each anchor is the part that is
out of that attacker's reach.
"""

from __future__ import annotations

import fcntl
import hashlib
import hmac
import json
import os
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from . import paths

GENESIS = "0" * 64
VERSION = 2
KEY_NAME = "AUDIT_HMAC_KEY"
V2_MARKER = "AUDIT_V2_STARTED"
HEAD_NAME = "AUDIT_HEAD_SEQ"


def _canonical(entry: dict[str, Any]) -> bytes:
    body = {k: v for k, v in entry.items() if k != "hash"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def _load_key() -> bytes:
    from .store import Store
    k = Store.get_internal(KEY_NAME)
    if k:
        return bytes.fromhex(k)
    lock = paths.ensure_private_dir(paths.state_dir()) / ".audit-key.lock"
    with open(lock, "a") as lf:
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        k = Store.get_internal(KEY_NAME)  # someone may have created it meanwhile
        if not k:
            k = secrets.token_hex(32)
            Store.set_internal(KEY_NAME, k)
    return bytes.fromhex(k)


class AuditLog:
    def __init__(self, path: Path | None = None, key: bytes | None = None) -> None:
        self.path = path or paths.audit_file()
        self._key = key
        self._migrated_from: str | None = None
        self._migrate_legacy()

    @property
    def anchor_path(self) -> Path:
        return self.path.with_name("anchor.json")

    def _k(self) -> bytes:
        if self._key is None:
            self._key = _load_key()
        return self._key

    def _digest(self, prev: str, entry: dict[str, Any]) -> str:
        return hmac.new(self._k(), prev.encode() + _canonical(entry), hashlib.sha256).hexdigest()

    def _migrate_legacy(self) -> None:
        """Move a genuine pre-v2 (keyless) log aside once, so the new chain starts clean.

        Hardened after review: tampering must never be "fixed" by a migration. We only
        migrate when (a) no v2 log has ever existed on this machine (marker kept in the
        keyring, out of reach of someone who only edits files), (b) there's no anchor,
        and (c) the first line is valid JSON without a version. Anything else is left in
        place so verify() reports it."""
        if not self.path.exists() or self.path.stat().st_size == 0:
            return
        from .store import Store
        if Store.get_internal(V2_MARKER) or self.anchor_path.exists():
            return
        with open(self.path, "rb") as f:
            first = next((ln for ln in f if ln.strip()), b"")
        try:
            e = json.loads(first)
        except json.JSONDecodeError:
            return
        if not isinstance(e, dict) or "v" in e:
            return
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
        os.replace(self.path, self.path.with_name(f"audit-legacy-{stamp}.jsonl"))
        self._migrated_from = f"audit-legacy-{stamp}.jsonl"

    # ---- writing --------------------------------------------------------
    @staticmethod
    def _last_line(fd: int) -> bytes | None:
        """Last non-empty line, read backwards in binary (safe for any length / UTF-8)."""
        size = os.lseek(fd, 0, os.SEEK_END)
        if size == 0:
            return None
        chunk, pos, buf = 65536, size, b""
        while pos > 0:
            step = min(chunk, pos)
            pos -= step
            os.lseek(fd, pos, os.SEEK_SET)
            buf = os.read(fd, step) + buf
            stripped = buf.rstrip(b"\n")
            nl = stripped.rfind(b"\n")
            if nl != -1:
                return stripped[nl + 1:]
        return buf.rstrip(b"\n") or None

    def append(self, entry: dict[str, Any]) -> dict[str, Any]:
        paths.ensure_private_dir(self.path.parent)
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.fchmod(fd, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX)
            last = self._last_line(fd)
            if last:
                prev = json.loads(last)
                prev_hash, seq = prev["hash"], int(prev.get("seq", 0)) + 1
            else:
                prev_hash, seq = GENESIS, 1
                from .store import Store
                if not Store.get_internal(V2_MARKER):
                    Store.set_internal(V2_MARKER, "1")
                if self._migrated_from:
                    entry = {**entry, "migrated_legacy_log": self._migrated_from}
            e = dict(entry)
            e.setdefault("ts", datetime.now(timezone.utc).isoformat(timespec="milliseconds"))
            e["v"], e["seq"], e["prev_hash"] = VERSION, seq, prev_hash
            e["hash"] = self._digest(prev_hash, e)
            os.write(fd, (json.dumps(e, ensure_ascii=True) + "\n").encode())
            os.fsync(fd)
            from .store import Store
            Store.set_internal(HEAD_NAME, str(seq))
            return e
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    # ---- reading --------------------------------------------------------
    def iter(self) -> Iterator[dict[str, Any]]:
        if not self.path.exists():
            return
        with open(self.path, "rb") as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        yield json.loads(line)
                    except json.JSONDecodeError:
                        continue

    def tail(self, n: int = 50, **filters: Any) -> list[dict[str, Any]]:
        rows = [e for e in self.iter() if all(e.get(k) == v for k, v in filters.items() if v is not None)]
        return rows[-n:]

    def head(self) -> tuple[int, str]:
        if not self.path.exists():
            return 0, GENESIS
        fd = os.open(self.path, os.O_RDONLY)
        try:
            last = self._last_line(fd)
        finally:
            os.close(fd)
        if not last:
            return 0, GENESIS
        e = json.loads(last)
        return int(e.get("seq", 0)), e["hash"]

    # ---- anchors ----------------------------------------------------------
    def write_anchor(self) -> dict[str, Any]:
        seq, h = self.head()
        a = {"seq": seq, "hash": h, "ts": datetime.now(timezone.utc).isoformat(timespec="seconds")}
        from .store import _atomic_write_private
        _atomic_write_private(self.anchor_path, json.dumps(a).encode())
        return a

    def read_anchor(self) -> dict[str, Any] | None:
        try:
            return json.loads(self.anchor_path.read_text())
        except (FileNotFoundError, json.JSONDecodeError):
            return None

    # ---- verification -------------------------------------------------------
    def verify(self) -> tuple[bool, int | None, str]:
        """Returns (ok, first bad line number (1-based) or None, message)."""
        prev, expect_seq, n = GENESIS, 1, 0
        seen: dict[int, str] = {}
        if self.path.exists():
            with open(self.path, "rb") as f:
                for n, raw in enumerate(f, 1):
                    raw = raw.strip()
                    if not raw:
                        continue
                    try:
                        e = json.loads(raw)
                    except json.JSONDecodeError:
                        return False, n, f"line {n} is not valid JSON"
                    if e.get("seq") != expect_seq:
                        return False, n, f"line {n}: sequence jumps to {e.get('seq')} (expected {expect_seq}) – entries removed or reordered"
                    if e.get("prev_hash") != prev:
                        return False, n, f"line {n}: chain broken – an entry before it was removed or reordered"
                    if not hmac.compare_digest(self._digest(prev, e), str(e.get("hash"))):
                        return False, n, f"line {n}: contents were modified (signature doesn't match)"
                    prev, seen[expect_seq] = e["hash"], e["hash"]
                    expect_seq += 1
        count = expect_seq - 1
        from .store import Store
        head = int(Store.get_internal(HEAD_NAME) or 0)
        if count < head:
            return False, None, f"log has {count} entries but {head} were written – entries were deleted"
        a = self.read_anchor()
        if a and a.get("seq", 0) > 0:
            if count < a["seq"]:
                return False, None, f"log has {count} entries but was anchored at {a['seq']} – newest entries were deleted"
            if seen.get(a["seq"]) != a["hash"]:
                return False, None, f"entry {a['seq']} doesn't match the anchor – history was rewritten"
        return True, None, f"{count} entries, signatures and chain intact" + (f", anchored at #{a['seq']}" if a else "")
