"""Local web UI (127.0.0.1 only): add / edit keys, view history, settings.

Security:
* bound to 127.0.0.1; requests whose Host header isn't localhost are rejected
  (blocks DNS-rebinding attacks from web pages you visit)
* login with a random token from `claude-vault ui` -> HttpOnly, SameSite=Strict cookie
* every form carries a CSRF token derived from the session
* no JavaScript, no external assets; secret values are write-only (never rendered)
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import webbrowser
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlencode

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from . import decide, paths, settings
from .service import Vault
from .store import POLICIES, VaultError, _atomic_write_private

TEMPLATES = Jinja2Templates(directory=str(Path(__file__).parent / "web" / "templates"))
COOKIE = "cv_session"
ALLOWED_HOSTS = {"127.0.0.1", "localhost"}


def ui_token() -> str:
    f = paths.ui_token_file()
    if f.exists():
        return f.read_text().strip()
    tok = secrets.token_urlsafe(32)
    _atomic_write_private(f, tok.encode())
    return tok


def _csrf(session: str) -> str:
    return hmac.new(session.encode(), b"csrf", hashlib.sha256).hexdigest()


def build_ui(vault: Vault) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    token = ui_token()

    @app.middleware("http")
    async def guard(request: Request, call_next):
        host = (request.headers.get("host") or "").rsplit(":", 1)[0].strip("[]")
        if host not in ALLOWED_HOSTS:
            return PlainTextResponse("bad host", status_code=400)
        if request.url.path != "/login":
            sess = request.cookies.get(COOKIE, "")
            if not sess or not hmac.compare_digest(sess.encode(), token.encode()):
                return HTMLResponse(
                    "<h3>claude-vault</h3><p>Open the UI with <code>claude-vault ui</code> in a terminal.</p>",
                    status_code=401)
            if request.method == "POST":
                # read the raw body (Starlette replays it to the route) - forms are urlencoded only
                if not (request.headers.get("content-type") or "").startswith("application/x-www-form-urlencoded"):
                    return PlainTextResponse("unsupported content type", status_code=415)
                sent = parse_qs((await request.body()).decode(errors="replace")).get("csrf", [""])[0]
                if not hmac.compare_digest(sent.encode(), _csrf(sess).encode()):
                    return PlainTextResponse("bad csrf token", status_code=403)
        resp = await call_next(request)
        resp.headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cache-Control"] = "no-store"
        return resp

    def render(request: Request, name: str, **ctx: Any) -> HTMLResponse:
        ctx.update(request=request, csrf=_csrf(request.cookies.get(COOKIE, "")),
                   flash=request.query_params.get("msg"), error=request.query_params.get("err"),
                   page=name.split(".")[0])
        return TEMPLATES.TemplateResponse(request, name, ctx)

    def back(path: str, msg: str | None = None, err: str | None = None) -> RedirectResponse:
        q = {k: v for k, v in (("msg", msg), ("err", err)) if v}
        return RedirectResponse(path + ("?" + urlencode(q) if q else ""), status_code=303)

    @app.get("/login")
    async def login(t: str = ""):
        if not hmac.compare_digest(t.encode(), token.encode()):
            return PlainTextResponse("invalid login link", status_code=401)
        r = RedirectResponse("/", status_code=303)
        r.set_cookie(COOKIE, token, httponly=True, samesite="strict", max_age=12 * 3600)
        return r

    # ---- keys -------------------------------------------------------------
    @app.get("/", response_class=HTMLResponse)
    async def keys_page(request: Request):
        return render(request, "keys.html", keys=vault.store.list(), policies=POLICIES)

    @app.post("/keys/add")
    async def add(name: str = Form(...), value: str = Form(...), policy: str = Form("ask"),
                  description: str = Form(""), allow_cmd: str = Form("")):
        try:
            m = vault.store.add(name.strip(), value, policy, description.strip(), allow_cmd)
        except VaultError as e:
            return back("/", err=str(e))
        vault.log_admin("add", m.name, policy=m.policy, via="ui")
        return back("/", msg=f"Added {m.name}")

    @app.post("/keys/{name}/edit")
    async def edit(name: str, policy: str = Form(...), description: str = Form(""), allow_cmd: str = Form("")):
        try:
            m = vault.store.update(name, policy=policy, description=description.strip(), allow_cmd=allow_cmd)
        except VaultError as e:
            return back("/", err=str(e))
        vault.log_admin("policy", m.name, policy=m.policy, allow_cmd=m.allow_cmd, via="ui")
        return back("/", msg=f"Saved {name}")

    @app.post("/keys/{name}/rotate")
    async def rotate(name: str, value: str = Form(...)):
        try:
            vault.store.rotate(name, value)
        except VaultError as e:
            return back("/", err=str(e))
        vault.log_admin("rotate", name, via="ui")
        return back("/", msg=f"New value saved for {name}")

    @app.post("/keys/{name}/rename")
    async def rename(name: str, new_name: str = Form(...)):
        try:
            vault.store.rename(name, new_name.strip())
        except VaultError as e:
            return back("/", err=str(e))
        vault.log_admin("rename", new_name.strip(), old=name, via="ui")
        return back("/", msg=f"Renamed {name} → {new_name.strip()}")

    @app.post("/keys/{name}/delete")
    async def delete(name: str, confirm: str = Form("")):
        if confirm != name:
            return back("/", err=f"Type {name} to confirm deletion")
        try:
            vault.store.delete(name)
        except VaultError as e:
            return back("/", err=str(e))
        vault.log_admin("delete", name, via="ui")
        return back("/", msg=f"Deleted {name}")

    # ---- history ----------------------------------------------------------
    @app.get("/history", response_class=HTMLResponse)
    async def history(request: Request, key: str = "", decision: str = "", by: str = "", limit: int = 200):
        rows = []
        for e in vault.audit.iter():
            if key and key not in e.get("secrets", []) and e.get("key") != key:
                continue
            if decision == "approved" and not (e.get("event") == "run" and e.get("approved")):
                continue
            if decision == "denied" and not (e.get("event") == "run" and not e.get("approved")):
                continue
            if by and e.get("decided_by") != by:
                continue
            rows.append(e)
        rows = rows[-max(1, min(limit, 2000)):][::-1]
        ok, line, msg = vault.audit.verify()
        labels = _labels()
        return render(request, "history.html", rows=rows, chain_ok=ok, chain_msg=msg,
                      keys=[m.name for m in vault.store.list()], f={"key": key, "decision": decision, "by": by},
                      labels=labels)

    @app.post("/history/label")
    async def label(hash: str = Form(...), approve: str = Form(...), risk: str = Form("routine")):
        _set_label(hash, approve == "yes", risk)
        return back("/history", msg="Label saved – it will be used next time you train the model")

    # ---- settings -----------------------------------------------------------
    @app.get("/settings", response_class=HTMLResponse)
    async def settings_page(request: Request):
        cfg = settings.load()
        from .store import Store
        from .telegram import TOKEN_NAME
        return render(request, "settings.html", cfg=cfg, tg_ok=bool(Store.get_internal(TOKEN_NAME) and cfg["telegram"].get("chat_id")),
                      remembered=decide.load_remembered(), approver=vault.human is not None,
                      model_loaded=vault.model is not None)

    @app.post("/settings/telegram-test")
    async def tg_test():
        if vault.notifier is None:
            return back("/settings", err="Telegram is not active. Run: claude-vault telegram setup, then restart the daemon")
        try:
            await vault.notifier.notify("🔔 claude-vault test message from the web UI")
        except Exception as e:
            return back("/settings", err=f"Telegram error: {e}")
        return back("/settings", msg="Test message sent")

    @app.post("/settings/timeout")
    async def set_timeout(seconds: int = Form(...)):
        seconds = max(15, min(seconds, 900))
        settings.update("telegram", approval_timeout_s=seconds)
        if vault.human is not None and hasattr(vault.human, "set_timeout"):
            vault.human.set_timeout(seconds)
        elif vault.human is not None and hasattr(vault.human, "timeout"):
            vault.human.timeout = seconds
        return back("/settings", msg=f"Approval timeout set to {seconds}s")

    @app.post("/settings/forget")
    async def forget(fp: str = Form(...)):
        decide.forget(fp)
        vault.log_admin("forget-remembered", fp[:12], via="ui")
        return back("/settings", msg="Removed")

    # model page is added by model.py when available
    try:
        from .model import add_ui_routes
        add_ui_routes(app, vault, render, back)
    except ImportError:
        @app.get("/model", response_class=HTMLResponse)
        async def model_missing(request: Request):
            return render(request, "model_missing.html")

    return app


# ---- labels for training (separate file so the audit log stays append-only) ----

def _labels_file() -> Path:
    return paths.state_dir() / "labels.json"


def _labels() -> dict[str, dict[str, Any]]:
    import json
    f = _labels_file()
    return json.loads(f.read_text()) if f.exists() else {}


def _set_label(entry_hash: str, approve: bool, risk: str) -> None:
    import json
    d = _labels()
    d[entry_hash] = {"approve": "yes" if approve else "no", "risk": risk}
    _atomic_write_private(_labels_file(), json.dumps(d, indent=1).encode())


# ---- CLI --------------------------------------------------------------------

def cmd_ui(a):
    port = settings.load()["ui"]["port"]
    url = f"http://127.0.0.1:{port}/login?t={ui_token()}"
    print("Opening the claude-vault UI. If no browser opens, visit this link (it contains your login token, don't share it):")
    print(url)
    if not a.no_browser and os.environ.get("DISPLAY"):
        webbrowser.open(url)


def register_cli(sub) -> None:
    s = sub.add_parser("ui", help="open the web UI (daemon must be running)")
    s.add_argument("--no-browser", action="store_true")
    s.set_defaults(fn=cmd_ui)
