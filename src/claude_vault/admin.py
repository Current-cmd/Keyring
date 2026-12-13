"""Admin API for the Keyring desktop app, on its OWN Unix socket.

``$XDG_RUNTIME_DIR/claude-vault-admin.sock`` (0600). This is deliberately a different
socket from the one the MCP server uses: the MCP socket has no admin endpoints at all.

Because Claude Code runs as the same user and could connect to this socket too, every
connection is checked with SO_PEERCRED: the peer's uid must be ours and its
``/proc/<pid>/cmdline`` must be the Keyring app. Anything else gets 403, is written to
the audit log and raised as an alert. This raises the bar; it is not a hard boundary:
a same-user process can still start a process that *looks* like the app (the same
limit as the keyring itself). Pair it with a Claude Code deny rule for the socket.

Values are only ever sent TO this API (add / rotate). No endpoint returns one, and
validation errors never echo request bodies.
"""

from __future__ import annotations

import asyncio
import os
import struct
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from uvicorn.protocols.http.h11_impl import H11Protocol

from . import decide, settings
from .allowlist import SAFE_EXAMPLE, problems
from .approvals import ApprovalError, CompositeApprover
from .codes import CodeError, CodeGate, binding_for
from .service import Vault
from .store import POLICIES, VaultError

CRED_PREFIX = "cred:"
CMD_MAX = 4000

# (uid, pid) -> (ok, why)
PeerCheck = Callable[[int, int], "tuple[bool, str]"]


# ---- peer credentials -------------------------------------------------------

class PeerCredH11Protocol(H11Protocol):
    """uvicorn's HTTP protocol, plus the SO_PEERCRED of the connection exposed to the app
    as scope['client'] == ('cred:<uid>:<pid>', 0)."""

    def connection_made(self, transport):  # type: ignore[override]
        super().connection_made(transport)
        import socket
        sock = transport.get_extra_info("socket")
        try:
            raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
            pid, uid, _gid = struct.unpack("3i", raw)
            self.client = (f"{CRED_PREFIX}{uid}:{pid}", 0)
        except Exception:
            self.client = None


def read_cmdline(pid: int) -> list[str]:
    try:
        raw = Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError:
        return []
    return [a.decode(errors="replace") for a in raw.split(b"\0") if a]


def launcher_paths() -> list[str]:
    return [str(Path.home() / ".local/bin/keyring-app")]


def is_keyring_app(argv: list[str]) -> bool:
    """`/usr/bin/python3 -m keyring_app ...` or the installed launcher path."""
    if not argv:
        return False
    exe = os.path.basename(argv[0])
    if exe.startswith("python") and argv[1:3] == ["-m", "keyring_app"]:
        return True
    if exe.startswith("python") and len(argv) >= 2 and argv[1] in launcher_paths():
        return True
    return argv[0] in launcher_paths()


def default_peer_check(uid: int, pid: int) -> tuple[bool, str]:
    if uid != os.getuid():
        return False, f"peer uid {uid} is not ours"
    argv = read_cmdline(pid)
    if not is_keyring_app(argv):
        return False, "peer is not the Keyring app: " + " ".join(argv)[:200]
    # /proc/<pid>/exe is unreadable for a process that set PR_SET_DUMPABLE=0 (the app does, to resist
    # ptrace), so the interpreter path is only checked when it can be read.
    try:
        exe = os.readlink(f"/proc/{pid}/exe")
        if not exe.startswith(("/usr/bin/", "/usr/local/bin/", "/bin/")):
            return False, f"peer binary {exe} is not a system python"
    except OSError:
        pass
    return True, ""


# ---- request bodies -----------------------------------------------------------

class Coded(BaseModel):
    code: str | None = Field(default=None, max_length=16, repr=False)


class AddKey(Coded):
    name: str = Field(max_length=64)
    value: str = Field(min_length=1, max_length=100_000, repr=False)
    policy: str = "ask"
    description: str = Field(default="", max_length=500)
    allow_cmd: str = Field(default="", max_length=2000)


class Rotate(BaseModel):
    value: str = Field(min_length=1, max_length=100_000, repr=False)


class Update(Coded):
    policy: str | None = None
    description: str | None = Field(default=None, max_length=500)
    allow_cmd: str | None = Field(default=None, max_length=2000)


class Rename(Coded):
    new_name: str = Field(max_length=64)


class CodeRequest(BaseModel):
    answer: str = "approve"


class Pattern(BaseModel):
    pattern: str = Field(max_length=2000)


class Answer(Coded):
    answer: str


class Label(Coded):
    hash: str = Field(max_length=128)
    approve: bool
    risk: str = "routine"


class Train(Coded):
    pass


class Timeout(BaseModel):
    seconds: int


class Version(Coded):
    version: str | None = None


# ---- helpers ---------------------------------------------------------------------

def _parse_ts(s: str | None) -> datetime | None:
    try:
        return datetime.fromisoformat(s) if s else None
    except ValueError:
        return None


def key_stats(vault: Vault) -> dict[str, dict[str, Any]]:
    cutoff = datetime.now(timezone.utc) - timedelta(days=7)
    out: dict[str, dict[str, Any]] = {}
    for e in vault.audit.iter():
        if e.get("event") != "run":
            continue
        ts = _parse_ts(e.get("ts"))
        for k in e.get("secrets", []):
            s = out.setdefault(k, {"used_7d": 0, "denied_7d": 0, "last_used": None, "last_cwd": None})
            if e.get("approved"):
                s["last_used"], s["last_cwd"] = e.get("ts"), e.get("cwd")
            if ts and ts >= cutoff:
                if e.get("approved"):
                    s["used_7d"] += 1
                else:
                    s["denied_7d"] += 1
    return out


def _meta(m) -> dict[str, Any]:
    return {"name": m.name, "policy": m.policy, "description": m.description, "allow_cmd": m.allow_cmd,
            "created": m.created, "updated": m.updated}


def _audit_row(e: dict[str, Any], labels: dict[str, Any]) -> dict[str, Any]:
    cmd = e.get("command") or ""
    row = {k: e.get(k) for k in ("seq", "hash", "ts", "event", "approved", "decided_by", "secrets", "cwd", "reason",
                                  "reasons", "danger", "human", "action", "key", "via", "exit_code", "answer",
                                  "peer", "path")}
    row["command"] = cmd if len(cmd) <= CMD_MAX else cmd[:CMD_MAX] + "…"
    row["label"] = labels.get(e.get("hash"))
    m = e.get("model")
    row["model"] = {"verdict": m.get("verdict"), "trusted": m.get("trusted"),
                    "p_approve": (m.get("details") or {}).get("p_approve"),
                    "risk": (m.get("details") or {}).get("risk")} if isinstance(m, dict) else None
    return row


def _matches(e: dict[str, Any], flt: str, key: str) -> bool:
    ev = e.get("event")
    if flt == "approved" and not (ev == "run" and e.get("approved")):
        return False
    if flt == "denied" and not ((ev == "run" and not e.get("approved")) or ev == "admin_denied"):
        return False
    if flt == "changes" and ev not in ("admin", "admin_denied"):
        return False
    if key and key not in (e.get("secrets") or []) and e.get("key") != key:
        return False
    return True


# ---- the app --------------------------------------------------------------------------

def build_admin_api(vault: Vault, approver: CompositeApprover, peer_check: PeerCheck | None = None) -> FastAPI:
    check = peer_check or default_peer_check
    api = FastAPI(title="claude-vault admin API", docs_url=None, redoc_url=None, openapi_url=None)
    gate = CodeGate()
    train_state: dict[str, Any] = {"running": False, "error": None, "result": None}
    last_reject = {"t": 0.0, "suppressed": 0}

    class NeedCode(Exception):
        pass

    @api.exception_handler(NeedCode)
    async def _need_code(request: Request, exc: NeedCode):
        return JSONResponse({"needs_code": True, "error": "A confirmation code was sent to your Telegram. "
                             "Enter it to confirm."}, status_code=428)

    @api.exception_handler(RequestValidationError)
    async def _bad_request(request: Request, exc: RequestValidationError):
        # never echo `input`: it may be a secret value
        errs = [{"loc": [str(x) for x in e.get("loc", [])], "msg": e.get("msg", "invalid")} for e in exc.errors()]
        return JSONResponse({"error": "invalid request: " + "; ".join(f"{'.'.join(e['loc'])} {e['msg']}" for e in errs),
                             "detail": errs}, status_code=422)

    @api.exception_handler(VaultError)
    async def _vault_error(request: Request, exc: VaultError):
        return JSONResponse({"error": str(exc)}, status_code=400)

    @api.exception_handler(CodeError)
    async def _code_error(request: Request, exc: CodeError):
        return JSONResponse({"error": str(exc)}, status_code=exc.status)

    @api.exception_handler(ApprovalError)
    async def _approval_error(request: Request, exc: ApprovalError):
        return JSONResponse({"error": str(exc)}, status_code=409)

    @api.middleware("http")
    async def peer_guard(request: Request, call_next):
        client = request.scope.get("client")
        ok, why = False, "no peer credentials"
        host = client[0] if client else ""
        if isinstance(host, str) and host.startswith(CRED_PREFIX):
            try:
                _, uid_s, pid_s = host.split(":")
                ok, why = check(int(uid_s), int(pid_s))
            except ValueError:
                ok, why = False, "malformed peer credentials"
        if not ok:
            now = time.monotonic()
            if now - last_reject["t"] > 5:
                n, last_reject["suppressed"] = last_reject["suppressed"], 0
                last_reject["t"] = now
                entry = {"event": "admin_denied", "reason": why, "peer": host, "path": request.url.path,
                         "suppressed_since_last": n}
                try:
                    await asyncio.to_thread(vault.audit.append, entry)
                except Exception:
                    pass
                await vault.alert(f"🚨 claude-vault: something other than the Keyring app tried to use the admin socket "
                                  f"({why}). Request: {request.method} {request.url.path}")
            else:
                last_reject["suppressed"] += 1
            return JSONResponse({"error": "forbidden: only the Keyring app may use this socket"}, status_code=403)
        return await call_next(request)

    def admin(action: str, name: str, **extra: Any) -> None:
        vault.log_admin(action, name, via="app", **extra)

    async def authorize(kind: str, payload: dict[str, Any], code: str | None, describe: str,
                        expires_at: float | None = None) -> None:
        """Out-of-band authorisation (Telegram one-time code bound to exactly this change).
        No code yet: send one and answer 428. Wrong/missing Telegram: refuse."""
        if vault.notifier is None:
            raise CodeError("This needs your confirmation on Telegram, which isn't set up. Set it up with "
                            "`claude-vault telegram setup`, or make this change with the claude-vault CLI in your own terminal.", 403)
        binding = binding_for(kind, payload)
        if not code:
            c = gate.issue(binding, expires_at)
            try:
                await vault.notifier.notify(f"🔐 The Keyring app asks to: {describe}\n\nCode: {c}\n\n"
                                            "Type it in the Keyring app yourself to confirm. Never give this code to Claude or paste it "
                                            "into a chat. If you didn't ask for this, ignore it.")
            except Exception:
                raise CodeError("Could not send the code to Telegram", 502) from None
            return_428()
        gate.verify(binding, code)

    def return_428():
        raise NeedCode()

    async def loosened(text: str, **extra: Any) -> None:
        await vault.alert(f"⚠️ claude-vault loosened via the Keyring app (confirmed with a code): {text}")

    # ---- health -----------------------------------------------------------------
    @api.get("/health")
    async def health():
        return {"ok": True, "pending": len(approver.pending), "telegram": approver.telegram is not None,
                "model": vault.model is not None, "policies": list(POLICIES)}

    # ---- keys -------------------------------------------------------------------
    @api.get("/keys")
    async def keys():
        stats = await asyncio.to_thread(key_stats, vault)
        blank = {"used_7d": 0, "denied_7d": 0, "last_used": None, "last_cwd": None}
        return [{**_meta(m), **stats.get(m.name, blank)} for m in vault.store.list()]

    @api.post("/keys")
    async def add_key(b: AddKey):
        if b.policy == "allow":
            await authorize("add-allow", {"name": b.name.strip(), "policy": b.policy, "description": b.description.strip(),
                                          "allow_cmd": b.allow_cmd}, b.code,
                            f"add key {b.name.strip()} with policy ALLOW (it can run on its own)")
        m = vault.store.add(b.name.strip(), b.value, b.policy, b.description.strip(), b.allow_cmd)
        admin("add", m.name, policy=m.policy, allow_cmd=m.allow_cmd)
        if m.policy == "allow":
            await loosened(f"added {m.name} as allow")
        return _meta(m)

    @api.post("/keys/{name}/rotate")
    async def rotate(name: str, b: Rotate):
        m = vault.store.rotate(name, b.value)
        admin("rotate", name)
        return _meta(m)

    @api.patch("/keys/{name}")
    async def update(name: str, b: Update):
        old = vault.store.get(name)
        rank = {"deny": 0, "ask": 1, "allow": 2}
        new_policy = b.policy if b.policy is not None else old.policy
        loosen = rank.get(new_policy, 0) > rank.get(old.policy, 0)
        if b.allow_cmd is not None and b.allow_cmd != old.allow_cmd:
            # a first allowlist on a non-allow key only restricts; every other change can widen what runs
            if not (not old.allow_cmd and new_policy != "allow"):
                loosen = True
        if loosen:
            await authorize("update", {"name": name, "policy": new_policy,
                                       "allow_cmd": b.allow_cmd if b.allow_cmd is not None else old.allow_cmd},
                            b.code, f"loosen {name}: policy {old.policy} -> {new_policy}"
                            + (f", allowlist -> {b.allow_cmd}" if b.allow_cmd is not None and b.allow_cmd != old.allow_cmd else ""))
        m = vault.store.update(name, policy=b.policy, description=b.description, allow_cmd=b.allow_cmd)
        admin("policy", name, policy=m.policy, allow_cmd=m.allow_cmd)
        if loosen:
            await loosened(f"{name} is now {m.policy}, allowlist {m.allow_cmd or '(none)'}")
        return _meta(m)

    @api.post("/keys/{name}/rename")
    async def rename(name: str, b: Rename):
        # renaming changes which name commands (and allowlists) refer to: confirm on Telegram
        vault.store.get(name)
        await authorize("rename", {"name": name, "new": b.new_name.strip()}, b.code,
                        f"rename key {name} to {b.new_name.strip()}")
        m = vault.store.rename(name, b.new_name.strip())
        admin("rename", m.name, old=name)
        return _meta(m)

    @api.delete("/keys/{name}")
    async def delete(name: str, code: str | None = None):
        vault.store.get(name)
        await authorize("delete", {"name": name}, code, f"delete key {name} (its value is removed for good)")
        vault.store.delete(name)
        admin("delete", name)
        return {"ok": True}

    @api.post("/allowlist/check")
    async def check_pattern(b: Pattern):
        p = problems(b.pattern)
        return {"safe": not p, "problems": p, "suggestion": SAFE_EXAMPLE if p else None}

    # ---- audit ------------------------------------------------------------------
    @api.get("/audit")
    async def audit(limit: int = 200, filter: str = "all", key: str = ""):
        from .web import _labels
        limit = max(1, min(limit, 2000))
        labels = _labels()

        def collect():
            rows = [e for e in vault.audit.iter() if _matches(e, filter, key)]
            return [_audit_row(e, labels) for e in rows[-limit:][::-1]]
        return {"rows": await asyncio.to_thread(collect)}

    @api.get("/audit/verify")
    async def verify():
        ok, line, msg = await asyncio.to_thread(vault.audit.verify)
        anchor = vault.audit.read_anchor()
        seq, _ = vault.audit.head()
        return {"ok": ok, "line": line, "message": msg, "anchor": anchor, "entries": seq}

    @api.post("/labels")
    async def label(b: Label):
        from .web import _set_label
        if b.risk not in ("routine", "exfiltration", "destructive", "unusual"):
            raise HTTPException(422, "unknown risk class")
        # labels are training data for the decision model, so they're confirmed like any other loosening
        await authorize("label", {"hash": b.hash, "approve": b.approve, "risk": b.risk}, b.code,
                        f"label a past request as {'should be approved' if b.approve else 'should be denied'} "
                        f"({b.risk}) for the decision model")
        _set_label(b.hash, b.approve, b.risk)
        admin("label", b.hash[:12], approve=b.approve, risk=b.risk)
        return {"ok": True}

    # ---- approvals --------------------------------------------------------------
    @api.get("/approvals")
    async def approvals():
        return {"pending": approver.list()}

    @api.post("/approvals/{rid}/answer")
    async def answer(rid: str, b: Answer):
        """deny needs nothing (always safe). approve/always need the one-time Telegram code for THIS request."""
        p = approver.check(rid, b.answer)
        if b.answer != "deny":
            await authorize("approval", {"rid": rid, "answer": b.answer}, b.code or "",
                            f"approve ({b.answer}) {p.command[:200]!r} using {', '.join(p.secrets)}", p.deadline)
        approver.resolve(rid, b.answer)
        admin("approval-answer", rid, answer=b.answer, keys=p.secrets, command=p.command[:300])
        return {"ok": True}

    @api.post("/approvals/{rid}/code")
    async def approval_code(rid: str, b: CodeRequest):
        p = approver.check(rid, b.answer)
        if b.answer == "deny":
            raise ApprovalError("denying needs no code")
        try:
            await authorize("approval", {"rid": rid, "answer": b.answer}, None, f"approve ({b.answer}) {p.command[:200]!r} "
                            f"using {', '.join(p.secrets)}", p.deadline)
        except NeedCode:
            return {"sent": True}

    @api.get("/remembered")
    async def remembered():
        return [{"id": fp, **v} for fp, v in decide.load_remembered().items()]

    @api.delete("/remembered/{fp}")
    async def forget(fp: str):
        decide.forget(fp)
        admin("forget-remembered", fp[:12])
        return {"ok": True}

    # ---- decision model ---------------------------------------------------------
    @api.get("/model")
    async def model_status():
        from .web import _labels
        m = vault.model
        out: dict[str, Any] = {"available": m is not None, "training": dict(train_state)}
        if m is None:
            out["hint"] = "The decision model is not installed or is disabled (uv sync --extra model)."
            return out
        try:
            from .model import QUESTIONS, list_versions, training_rows
            rows = await asyncio.to_thread(training_rows, vault.audit, vault.store, _labels())
            try:
                import laya
                need = laya.VegaAgent.min_rows(QUESTIONS)
            except Exception:
                need = 30
            versions = list_versions()
        except ImportError:
            rows, need, versions = [], 30, []
        out.update(ready=bool(getattr(m, "ready", False)), trusted=bool(getattr(m, "trusted", False)),
                   error=getattr(m, "error", None), info=getattr(m, "info", {}), need=need, versions=versions,
                   labels={"total": len(rows), "yes": sum(1 for r in rows if r["gold"]["approve"]),
                           "no": sum(1 for r in rows if not r["gold"]["approve"])},
                   active=(getattr(m, "info", {}) or {}).get("version"))
        return out

    @api.post("/model/train")
    async def train(b: Train):
        m = vault.model
        if m is None:
            raise VaultError("the decision model is not loaded")
        if train_state["running"]:
            raise VaultError("training is already running")
        await authorize("model-train", {}, b.code, "train the decision model (a trusted model can auto-approve requests)")
        from .model import training_rows
        from .web import _labels
        train_state.update(running=True, error=None, result=None)

        async def job():
            try:
                rows = training_rows(vault.audit, vault.store, _labels())
                meta = await asyncio.to_thread(m.train, rows)
                train_state["result"] = {"version": meta["version"], "trusted": meta["trusted"], "n_rows": meta["n_rows"]}
                admin("model-train", meta["version"], trusted=meta["trusted"], n_rows=meta["n_rows"])
                await vault.alert(f"🧠 claude-vault model retrained from the app: {meta['version']} "
                                  f"({meta['n_rows']} decisions, trusted={meta['trusted']})")
            except Exception as e:
                train_state["error"] = f"{type(e).__name__}: {e}"
            finally:
                train_state["running"] = False
        api.state.train_task = asyncio.create_task(job())
        return {"started": True}

    @api.post("/model/activate")
    async def activate(b: Version):
        m = vault.model
        if m is None:
            raise VaultError("the decision model is not loaded")
        if b.version:
            await authorize("model-activate", {"version": b.version}, b.code,
                            f"activate decision model {b.version} (a trusted model can auto-approve requests)")
        try:
            m.activate(b.version or None)
        except ValueError as e:
            raise VaultError(str(e)) from None
        admin("model-activate", b.version or "untrained")
        return {"ok": True}

    # ---- settings ---------------------------------------------------------------
    @api.get("/settings")
    async def get_settings():
        cfg = settings.load()
        tg = approver.telegram is not None
        return {"telegram": {"configured": tg, "chat_id_set": bool(cfg.get("telegram", {}).get("chat_id"))},
                "approval_timeout_s": int(approver.timeout), "remembered": len(decide.load_remembered()),
                "web_ui_port": cfg.get("ui", {}).get("port")}

    @api.post("/settings/timeout")
    async def set_timeout(b: Timeout):
        s = max(15, min(b.seconds, 900))
        settings.update("telegram", approval_timeout_s=s)
        approver.set_timeout(s)
        admin("approval-timeout", str(s))
        return {"approval_timeout_s": s}

    @api.post("/settings/telegram-test")
    async def telegram_test():
        if vault.notifier is None:
            raise VaultError("Telegram is not set up. Run `claude-vault telegram setup` in a terminal, then restart the vault.")
        try:
            await vault.notifier.notify("🔔 claude-vault test message from the Keyring app")
        except Exception as e:
            raise VaultError(f"Telegram error: {type(e).__name__}") from None
        return {"ok": True}

    return api
