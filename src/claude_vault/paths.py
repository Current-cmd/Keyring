"""Filesystem locations. Override the root with CLAUDE_VAULT_HOME (used by tests)."""

from __future__ import annotations

import os
from pathlib import Path


def _xdg(var: str, default: str) -> Path:
    return Path(os.environ.get(var) or Path.home() / default)


def _root_override() -> Path | None:
    v = os.environ.get("CLAUDE_VAULT_HOME")
    return Path(v) if v else None


def config_dir() -> Path:
    r = _root_override()
    return (r / "config") if r else _xdg("XDG_CONFIG_HOME", ".config") / "claude-vault"


def state_dir() -> Path:
    r = _root_override()
    return (r / "state") if r else _xdg("XDG_STATE_HOME", ".local/state") / "claude-vault"


def data_dir() -> Path:
    r = _root_override()
    return (r / "data") if r else _xdg("XDG_DATA_HOME", ".local/share") / "claude-vault"


def runtime_dir() -> Path:
    r = _root_override()
    if r:
        return r / "run"
    return Path(os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid()}")


def policy_file() -> Path:
    return config_dir() / "policy.toml"


def settings_file() -> Path:
    return config_dir() / "settings.toml"


def audit_file() -> Path:
    return state_dir() / "audit.jsonl"


def socket_path() -> Path:
    return runtime_dir() / "claude-vault.sock"


def admin_socket_path() -> Path:
    return runtime_dir() / "claude-vault-admin.sock"


def ui_token_file() -> Path:
    return config_dir() / "ui-token"


def ensure_private_dir(p: Path) -> Path:
    p.mkdir(parents=True, exist_ok=True)
    os.chmod(p, 0o700)
    return p
