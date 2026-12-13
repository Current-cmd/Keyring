"""Non-secret settings (settings.toml). Secrets such as the Telegram bot token are
kept in the keyring via Store.set_internal, never here."""

from __future__ import annotations

import tomllib
from typing import Any

import tomli_w

from . import paths
from .store import _atomic_write_private

DEFAULTS: dict[str, Any] = {
    "ui": {"port": 8737},
    "telegram": {"approval_timeout_s": 120},
    "model": {"enabled": True, "reader": "0.8b"},
}


def load() -> dict[str, Any]:
    cfg = {k: dict(v) for k, v in DEFAULTS.items()}
    f = paths.settings_file()
    if f.exists():
        with open(f, "rb") as fh:
            for section, values in tomllib.load(fh).items():
                cfg.setdefault(section, {}).update(values)
    return cfg


def save(cfg: dict[str, Any]) -> None:
    _atomic_write_private(paths.settings_file(), tomli_w.dumps(cfg).encode())


def update(section: str, **values: Any) -> dict[str, Any]:
    cfg = load()
    cfg.setdefault(section, {}).update(values)
    save(cfg)
    return cfg
