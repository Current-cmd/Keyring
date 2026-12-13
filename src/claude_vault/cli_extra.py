"""CLI commands that need the daemon / UI / Telegram / model modules."""

from __future__ import annotations

import asyncio


def cmd_serve(a):
    from .daemon import serve
    asyncio.run(serve())


def register(sub) -> None:
    s = sub.add_parser("serve", help="run the daemon (socket API, web UI, Telegram bot)")
    s.set_defaults(fn=cmd_serve)
    for mod in ("web", "telegram", "model", "setupcli"):
        try:
            m = __import__(f"claude_vault.{mod}", fromlist=["register_cli"])
            if hasattr(m, "register_cli"):
                m.register_cli(sub)
        except ImportError:
            pass
