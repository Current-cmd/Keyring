"""`claude-vault serve`: the long-running daemon.

* Unix socket API (``$XDG_RUNTIME_DIR/claude-vault.sock``, mode 600) used by the
  MCP server. Only your user can connect.
* Web UI on 127.0.0.1 (added by ``web.py``).
* Telegram bot for alerts and approvals (added by ``telegram.py``).
"""

from __future__ import annotations

import asyncio
import logging
import os
import signal
from typing import Any

import uvicorn
from fastapi import FastAPI
from pydantic import BaseModel, Field

from . import paths, settings
from .approvals import CompositeApprover
from .decide import Request
from .service import Vault

log = logging.getLogger("claude-vault")


class LeakBody(BaseModel):
    tool: str = Field(default="", max_length=100)
    keys: list[str] = Field(default_factory=list, max_length=20)


class RunBody(BaseModel):
    command: str = Field(min_length=1, max_length=20_000)
    secrets: list[str] = Field(min_length=1, max_length=20)
    reason: str = Field(default="", max_length=2_000)
    cwd: str | None = None
    timeout: float = 120
    client: dict[str, Any] = Field(default_factory=dict)
    # an older MCP server may still send "path": it is ignored (extra fields are dropped); commands always get
    # the vault's fixed PATH


def build_api(vault: Vault) -> FastAPI:
    api = FastAPI(title="claude-vault socket API", docs_url=None, redoc_url=None, openapi_url=None)

    @api.get("/health")
    async def health():
        return {"ok": True, "model": vault.model is not None, "approver": vault.human is not None}

    @api.get("/secrets")
    async def secrets():
        return vault.list_secrets()

    @api.post("/run")
    async def run(body: RunBody):
        return await vault.run_with_secrets(Request(**body.model_dump()))

    last_leak = [0.0]

    @api.post("/leak")
    async def leak(body: LeakBody):
        """The PostToolUse hook saw a key value in a tool's output. Only names come in; at most one alert a minute
        (anyone who can reach this socket could call it)."""
        import time
        known = {m.name for m in vault.store.list()}
        keys = sorted(k for k in body.keys if k in known)
        if not keys:
            return {"ok": True}
        vault.audit.append({"event": "leak", "tool": body.tool, "secrets": keys})
        if time.time() - last_leak[0] > 60:
            last_leak[0] = time.time()
            await vault.alert(f"🚨 claude-vault: the value of {', '.join(keys)} appeared in the output of Claude's "
                              f"{body.tool or 'tool'} call (outside the vault). Rotate it.")
        return {"ok": True}

    return api


def make_unix_socket(path) -> "socket.socket":
    """Create the listening socket ourselves, owner-only from the first instant.
    (uvicorn's own `uds=` path chmods the socket to 0666.)"""
    import socket

    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        path.unlink()
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    old = os.umask(0o177)
    try:
        s.bind(str(path))
    finally:
        os.umask(old)
    os.chmod(path, 0o600)
    s.listen(64)
    s.setblocking(False)
    return s


def build_vault() -> Vault:
    vault = Vault()
    cfg = settings.load()
    bot = None
    try:
        from .telegram import TelegramBot
        bot = TelegramBot.from_store(cfg)
        if bot is not None:
            vault.notifier = bot
    except ImportError:
        pass
    # in-app approvals always work; Telegram is added when configured (first answer wins)
    vault.human = CompositeApprover(bot, float(cfg.get("telegram", {}).get("approval_timeout_s", 120)))
    if cfg.get("model", {}).get("enabled", True):
        try:
            from .model import load_model
            vault.model = load_model(cfg)
        except ImportError:
            log.info("decision model not installed (uv sync --extra model)")
        except Exception as e:  # never fail to start because of the model
            log.warning("decision model failed to load: %s", e)
    return vault


def quiet_http_loggers() -> None:
    """httpx logs full request URLs at INFO, and Telegram URLs contain the bot token."""
    for noisy in ("httpx", "httpcore", "urllib3"):
        logging.getLogger(noisy).setLevel(logging.WARNING)


VERIFY_EVERY_S = 600
ANCHOR_EVERY_S = 3600


async def watch_audit(vault: Vault) -> None:
    """Verify the audit log regularly, alert on tampering, and send anchors to Telegram
    so that deleting the newest entries can be detected from outside this machine."""
    last_ok, last_anchor = True, 0.0
    while True:
        try:
            ok, _, msg = await asyncio.to_thread(vault.audit.verify)
            if not ok and last_ok:
                log.warning("audit log verification FAILED: %s", msg)
                await vault.alert(f"🚨 claude-vault audit log failed verification: {msg}")
            last_ok = ok
            now = asyncio.get_running_loop().time()
            if ok and now - last_anchor >= ANCHOR_EVERY_S:
                a = await asyncio.to_thread(vault.audit.write_anchor)
                if a["seq"]:
                    await vault.alert(f"📌 claude-vault audit anchor: entry #{a['seq']}, hash {a['hash'][:16]}…")
                last_anchor = now
        except asyncio.CancelledError:
            raise
        except Exception as e:
            log.warning("audit watch error: %s", e)
        await asyncio.sleep(VERIFY_EVERY_S)


async def serve() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    quiet_http_loggers()
    vault = build_vault()
    sock = paths.socket_path()
    listener = make_unix_socket(sock)
    api_server = uvicorn.Server(uvicorn.Config(build_api(vault), log_level="warning"))
    tasks = [asyncio.create_task(api_server.serve(sockets=[listener]), name="socket-api")]

    from .admin import PeerCredH11Protocol, build_admin_api
    admin_sock = paths.admin_socket_path()
    admin_listener = make_unix_socket(admin_sock)
    admin_server = uvicorn.Server(uvicorn.Config(build_admin_api(vault, vault.human), http=PeerCredH11Protocol,
                                                 log_level="warning"))
    tasks.append(asyncio.create_task(admin_server.serve(sockets=[admin_listener]), name="admin-api"))

    try:
        from .web import build_ui
        cfg = settings.load()
        port = int(cfg.get("ui", {}).get("port", 8737))
        ui_server = uvicorn.Server(uvicorn.Config(build_ui(vault), host="127.0.0.1", port=port, log_level="warning"))
        tasks.append(asyncio.create_task(ui_server.serve(), name="web-ui"))
    except ImportError:
        ui_server = None

    tasks.append(asyncio.create_task(watch_audit(vault), name="audit-watch"))

    bot = vault.human.telegram
    if bot is not None and hasattr(bot, "poll_forever"):
        tasks.append(asyncio.create_task(bot.poll_forever(), name="telegram"))

    await asyncio.sleep(0.5)
    log.info("socket API on %s, admin API on %s", sock, admin_sock)
    await vault.alert("🟢 claude-vault started")

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop.set)
    done_waiter = asyncio.create_task(stop.wait())
    await asyncio.wait([done_waiter, *tasks], return_when=asyncio.FIRST_COMPLETED)

    await vault.alert("🔴 claude-vault stopping")
    api_server.should_exit = True
    admin_server.should_exit = True
    if ui_server:
        ui_server.should_exit = True
    for t in tasks:
        if t.get_name() in ("telegram", "audit-watch"):
            t.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)
    for sp in (sock, admin_sock):
        if sp.exists():
            sp.unlink()
