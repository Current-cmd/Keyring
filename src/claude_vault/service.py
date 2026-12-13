"""The vault service: ties store, decisions, runner, audit and alerts together.

Both the daemon (socket API for MCP, web UI, Telegram) and tests use this.
"""

from __future__ import annotations

import asyncio
import time
from collections import deque
from dataclasses import asdict
from typing import Any, Protocol

from . import runner
from .audit import AuditLog
from .decide import DecisionModel, HumanApprover, Outcome, Request, decide
from .execenv import describe_program, resolve_program
from .policy import split_simple
from .store import Store, VaultError

BURST_LIMIT = 20  # requests per minute before an alert


class Notifier(Protocol):
    async def notify(self, text: str) -> None: ...


class Vault:
    def __init__(self, store: Store | None = None, audit: AuditLog | None = None,
                 model: DecisionModel | None = None, human: HumanApprover | None = None,
                 notifier: Notifier | None = None) -> None:
        self.store = store or Store()
        self.audit = audit or AuditLog()
        self.model = model
        self.human = human
        self.notifier = notifier
        self._recent: deque[float] = deque(maxlen=500)
        self._seen_cwds: set[tuple[str, str]] = set()
        self._seen_programs: set[tuple[str, str]] = set()
        self._run_lock = asyncio.Semaphore(4)
        for e in self.audit.iter():
            if e.get("event") == "run" and e.get("approved"):
                for s in e.get("secrets", []):
                    self._seen_cwds.add((s, e.get("cwd") or ""))
                    if e.get("program"):
                        self._seen_programs.add((s, e["program"]))

    # ---- read-only info for Claude --------------------------------------
    def list_secrets(self) -> list[dict[str, str]]:
        return [{"name": m.name, "policy": m.policy, "description": m.description} for m in self.store.list()]

    # ---- alerts ---------------------------------------------------------
    async def alert(self, text: str) -> None:
        if self.notifier is None:
            return
        try:
            await self.notifier.notify(text)
        except Exception:  # alerting must never break a request
            pass

    def _rate_last_minute(self) -> int:
        now = time.time()
        return sum(1 for t in self._recent if now - t < 60)

    def _rate_last_10min(self) -> int:
        now = time.time()
        return sum(1 for t in self._recent if now - t < 600)

    # ---- the one privileged operation ----------------------------------
    async def run_with_secrets(self, req: Request) -> dict[str, Any]:
        self._recent.append(time.time())
        req.program = await asyncio.to_thread(resolve_program, req.command, req.cwd)
        prog_path = req.program.get("path") or ""
        base = {
            "event": "run",
            "secrets": sorted(set(req.secrets)),
            "command": req.command,
            "cwd": req.cwd,
            "reason": req.reason,
            "client": req.client,
            "program": req.program.get("path"),
            "program_sha256": req.program.get("sha256"),
        }
        try:
            metas = [self.store.get(n) for n in sorted(set(req.secrets))]
        except VaultError as e:
            self.audit.append({**base, "approved": False, "decided_by": "rule", "reasons": [str(e)]})
            return {"ok": False, "error": str(e)}

        if self._rate_last_minute() > BURST_LIMIT:
            await self.alert(f"⚠️ claude-vault: burst of {self._rate_last_minute()} key requests in the last minute")

        context = {"requests_last_10min": self._rate_last_10min(),
                   "new_location": any((m.name, req.cwd or "") not in self._seen_cwds for m in metas),
                   "new_program": any((m.name, prog_path) not in self._seen_programs for m in metas)}
        outcome: Outcome = await decide(req, metas, model=self.model, human=self.human, context=context)

        entry = {
            **base,
            "approved": outcome.approved,
            "decided_by": outcome.decided_by,
            "reasons": outcome.reasons,
            "rule": outcome.rule.decision,
            "danger": outcome.rule.danger,
            "model": asdict(outcome.model) if outcome.model else None,
            "human": outcome.human,
            "context": context,
        }

        if not outcome.approved:
            self.audit.append(entry)
            if outcome.human != "deny":  # you pressed Deny yourself: no need to tell you again
                await self.alert(
                    "⛔ claude-vault denied a request\n"
                    f"keys: {', '.join(base['secrets'])}\ncommand: {req.command[:300]}\n"
                    f"why: {'; '.join(outcome.reasons)}"
                )
            return {"ok": False, "denied": True, "decided_by": outcome.decided_by, "reasons": outcome.reasons}

        m = outcome.model
        if m and m.details.get("risk") in ("exfiltration", "destructive") and outcome.decided_by != "human":
            await self.alert(f"🧠 claude-vault: model thinks a request looks like {m.details['risk']} "
                             f"(p={m.details.get('risk_p')}) – {', '.join(base['secrets'])}: {req.command[:200]}")
        if context["new_location"] and outcome.decided_by != "human":
            await self.alert(f"ℹ️ claude-vault: {', '.join(base['secrets'])} used from a new location: {req.cwd}")
        for meta in metas:
            self._seen_cwds.add((meta.name, req.cwd or ""))
            if prog_path:
                self._seen_programs.add((meta.name, prog_path))

        passthrough = sorted({v for meta in metas for v in meta.env_passthrough})
        allow_unix = any(meta.allow_unix_sockets for meta in metas)
        try:
            async with self._run_lock:
                # values are read only once a run slot is free, and dropped right after
                values = self.store._reveal([meta.name for meta in metas])
                everything = await asyncio.to_thread(self.store._reveal_all_for_scrub)
                everything.update(values)
                argv = None
                if outcome.decided_by == "rule":
                    # auto-allowed: run exactly the checked words, no shell in between
                    argv = split_simple(req.command.strip(), values)
                    argv[0] = prog_path
                res = await asyncio.to_thread(runner.run, req.command, values, req.cwd, req.timeout,
                                              argv=argv, scrub_values=everything, passthrough=passthrough,
                                              allow_unix_sockets=allow_unix)
                del values, everything, argv
        except (runner.RunnerError, VaultError, OSError, ValueError) as e:
            entry.update(exit_code=None, error=str(e))
            self.audit.append(entry)
            return {"ok": False, "error": str(e), "decided_by": outcome.decided_by}

        entry.update(exit_code=res.exit_code, duration_s=res.duration_s, timed_out=res.timed_out,
                     redactions=res.redactions, shell=outcome.decided_by != "rule")
        self.audit.append(entry)
        if res.redactions:
            await self.alert(f"🧽 claude-vault redacted {res.redactions} key value(s) from the output of: "
                             f"{req.command[:200]}\nprogram: {describe_program(req.program)}")
        return {
            "ok": True,
            "decided_by": outcome.decided_by,
            "exit_code": res.exit_code,
            "stdout": res.stdout,
            "stderr": res.stderr,
            "timed_out": res.timed_out,
            "truncated": res.truncated,
            "duration_s": res.duration_s,
            "redactions": res.redactions,
        }

    # ---- admin events (UI / CLI) are audited too ------------------------
    def log_admin(self, action: str, name: str, **extra: Any) -> None:
        self.audit.append({"event": "admin", "action": action, "key": name, **extra})
