"""Key storage.

Secret *values* live only in the OS keyring (GNOME Keyring via Secret Service on
Linux, Keychain on macOS) under the service name ``claude-vault``. Everything else
about a key (policy, description, command allowlist) lives in ``policy.toml``,
which never contains a secret.

There is deliberately no public "get value" API: values are only read by
``Store._reveal`` for injection into a subprocess.
"""

from __future__ import annotations

import os
import re
import tempfile
import tomllib
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

import keyring
import tomli_w

from . import paths

SERVICE = "claude-vault"
POLICIES = ("allow", "ask", "deny")
NAME_RE = re.compile(r"^[A-Z_][A-Z0-9_]{0,63}$")
# Names reserved for the vault's own use (e.g. Telegram bot token). They can't be
# injected into commands.
INTERNAL_PREFIX = "_CLAUDE_VAULT_"


class VaultError(Exception):
    pass


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class KeyMeta:
    name: str
    policy: str = "ask"
    description: str = ""
    allow_cmd: str = ""  # optional regex the command must FULLY match
    # extra variables from the daemon's environment this key's commands may see (e.g. SSH_AUTH_SOCK, GH_CONFIG_DIR)
    env_passthrough: list[str] = field(default_factory=list)
    # let commands using this key open Unix sockets (needed for ssh-agent); off = seccomp blocks D-Bus, docker.sock...
    allow_unix_sockets: bool = False
    created: str = field(default_factory=_now)
    updated: str = field(default_factory=_now)

    def validate(self) -> None:
        if not NAME_RE.match(self.name):
            raise VaultError(
                f"invalid key name {self.name!r}: use UPPER_SNAKE_CASE (A-Z, 0-9, _), max 64 chars"
            )
        from .execenv import blocked_name
        if blocked_name(self.name):
            raise VaultError(f"{self.name} is a variable that changes how shells or programs behave; pick another name")
        for v in self.env_passthrough:
            if not NAME_RE.match(v) or blocked_name(v):
                raise VaultError(f"can't pass through {v!r}: not a plain variable name, or one that changes how "
                                 "shells or programs behave")
        if self.policy not in POLICIES:
            raise VaultError(f"invalid policy {self.policy!r}: choose one of {', '.join(POLICIES)}")
        if self.allow_cmd:
            from .allowlist import SAFE_EXAMPLE, problems
            p = problems(self.allow_cmd)
            if p:
                raise VaultError("unsafe command allowlist: " + "; ".join(p)
                                 + f". Spell out each argument, e.g. {SAFE_EXAMPLE}")


def _atomic_write_private(path, data: bytes) -> None:
    paths.ensure_private_dir(path.parent)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise


class Store:
    def __init__(self) -> None:
        self.path = paths.policy_file()

    # ---- metadata -------------------------------------------------------
    def _load(self) -> dict[str, KeyMeta]:
        if not self.path.exists():
            return {}
        with open(self.path, "rb") as f:
            raw = tomllib.load(f)
        known = set(KeyMeta.__dataclass_fields__) - {"name"}
        return {n: KeyMeta(name=n, **{k: x for k, x in v.items() if k in known}) for n, v in raw.get("keys", {}).items()}

    def _save(self, metas: dict[str, KeyMeta]) -> None:
        doc = {"keys": {n: {k: v for k, v in asdict(m).items() if k != "name"} for n, m in sorted(metas.items())}}
        _atomic_write_private(self.path, tomli_w.dumps(doc).encode())

    def list(self) -> list[KeyMeta]:
        return sorted(self._load().values(), key=lambda m: m.name)

    def get(self, name: str) -> KeyMeta:
        metas = self._load()
        if name not in metas:
            raise VaultError(f"no such key: {name}")
        return metas[name]

    def exists(self, name: str) -> bool:
        return name in self._load()

    # ---- mutation -------------------------------------------------------
    def add(self, name: str, value: str, policy: str = "ask", description: str = "", allow_cmd: str = "") -> KeyMeta:
        if name.startswith(INTERNAL_PREFIX):
            raise VaultError(f"names starting with {INTERNAL_PREFIX} are reserved")
        metas = self._load()
        if name in metas:
            raise VaultError(f"key {name} already exists (use rotate to change its value)")
        if not value:
            raise VaultError("empty value")
        meta = KeyMeta(name=name, policy=policy, description=description, allow_cmd=allow_cmd)
        meta.validate()
        keyring.set_password(SERVICE, name, value)
        metas[name] = meta
        self._save(metas)
        return meta

    def rotate(self, name: str, value: str) -> KeyMeta:
        metas = self._load()
        if name not in metas:
            raise VaultError(f"no such key: {name}")
        if not value:
            raise VaultError("empty value")
        keyring.set_password(SERVICE, name, value)
        metas[name].updated = _now()
        self._save(metas)
        return metas[name]

    def update(self, name: str, *, policy: str | None = None, description: str | None = None,
               allow_cmd: str | None = None) -> KeyMeta:
        metas = self._load()
        if name not in metas:
            raise VaultError(f"no such key: {name}")
        m = metas[name]
        if policy is not None:
            m.policy = policy
        if description is not None:
            m.description = description
        if allow_cmd is not None:
            m.allow_cmd = allow_cmd
        m.validate()
        m.updated = _now()
        self._save(metas)
        return m

    def rename(self, old: str, new: str) -> KeyMeta:
        metas = self._load()
        if old not in metas:
            raise VaultError(f"no such key: {old}")
        if new in metas:
            raise VaultError(f"key {new} already exists")
        if new.startswith(INTERNAL_PREFIX):
            raise VaultError(f"names starting with {INTERNAL_PREFIX} are reserved")
        m = metas.pop(old)
        m.name = new
        m.validate()
        value = keyring.get_password(SERVICE, old)
        if value is None:
            raise VaultError(f"keyring has no value for {old}")
        keyring.set_password(SERVICE, new, value)
        try:
            keyring.delete_password(SERVICE, old)
        except keyring.errors.PasswordDeleteError:
            pass
        m.updated = _now()
        metas[new] = m
        self._save(metas)
        return m

    def delete(self, name: str) -> None:
        metas = self._load()
        if name not in metas:
            raise VaultError(f"no such key: {name}")
        try:
            keyring.delete_password(SERVICE, name)
        except keyring.errors.PasswordDeleteError:
            pass
        del metas[name]
        self._save(metas)

    # ---- internal-only --------------------------------------------------
    def _reveal(self, names: list[str]) -> dict[str, str]:
        """Return values for injection. Only the runner path may call this."""
        out: dict[str, str] = {}
        for n in names:
            v = keyring.get_password(SERVICE, n)
            if v is None:
                raise VaultError(f"keyring has no value for {n}")
            out[n] = v
        return out

    def _reveal_all_for_scrub(self) -> dict[str, str]:
        """Every stored value, for redaction only (a command for key A must not leak key B either)."""
        out: dict[str, str] = {}
        for m in self._load().values():
            v = keyring.get_password(SERVICE, m.name)
            if v:
                out[m.name] = v
        return out

    # Internal secrets (Telegram token etc.) are not in policy.toml and can never
    # be injected into commands.
    @staticmethod
    def set_internal(name: str, value: str) -> None:
        keyring.set_password(SERVICE, INTERNAL_PREFIX + name, value)

    @staticmethod
    def get_internal(name: str) -> str | None:
        return keyring.get_password(SERVICE, INTERNAL_PREFIX + name)


def parse_dotenv(text: str) -> dict[str, str]:
    """Minimal .env parser: KEY=VALUE, optional 'export ', quotes, # comments."""
    out: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].lstrip()
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        k, v = k.strip(), v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
            v = v[1:-1]
        elif " #" in v:
            v = v.split(" #", 1)[0].rstrip()
        if k:
            out[k] = v
    return out
