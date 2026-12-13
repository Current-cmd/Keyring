"""Decision pipeline: rules -> remembered approvals -> model -> human.

Invariants (tested):
  * a rule `deny` is final
  * the model may only auto-approve when the rules said `ask` (never `deny`),
    the command is not flagged `danger`, and the model is fitted/trusted
  * with no human approver available, anything that needs a human is denied
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import tempfile
from dataclasses import dataclass, field
from typing import Any, Protocol

from . import paths
from .policy import RuleResult, evaluate
from .store import KeyMeta


@dataclass
class Request:
    command: str
    secrets: list[str]
    reason: str = ""
    cwd: str | None = None
    timeout: float = 120
    path: str | None = None  # PATH of the calling Claude session
    client: dict[str, Any] = field(default_factory=dict)


@dataclass
class ModelVerdict:
    verdict: str  # approve | deny | review
    trusted: bool  # False before the model has been fitted/calibrated
    details: dict[str, Any] = field(default_factory=dict)


class DecisionModel(Protocol):
    def judge(self, req: Request, metas: list[KeyMeta], rule: RuleResult, context: dict[str, Any]) -> ModelVerdict: ...


class HumanApprover(Protocol):
    async def ask(self, req: Request, rule: RuleResult, model: ModelVerdict | None) -> str:
        """Return 'approve', 'deny', 'always' (approve + remember) or 'timeout'."""
        ...


@dataclass
class Outcome:
    approved: bool
    decided_by: str  # rule | remembered | model | human | none
    reasons: list[str]
    rule: RuleResult
    model: ModelVerdict | None = None
    human: str | None = None


# ---- remembered approvals ("Always allow this pattern") -----------------

def _remember_file():
    return paths.config_dir() / "remembered.json"


def _fingerprint(command: str, secrets: list[str], cwd: str | None = None) -> str:
    # tied to the folder too: "./deploy.sh" approved in one repo must not run elsewhere
    return hashlib.sha256(json.dumps([command.strip(), sorted(secrets), cwd or ""]).encode()).hexdigest()


def _write_remembered(data: dict[str, Any]) -> None:
    paths.ensure_private_dir(_remember_file().parent)
    fd, tmp = tempfile.mkstemp(dir=_remember_file().parent)
    with os.fdopen(fd, "w") as fh:
        json.dump(data, fh, indent=1)
    os.chmod(tmp, 0o600)
    os.replace(tmp, _remember_file())


def load_remembered() -> dict[str, dict[str, Any]]:
    f = _remember_file()
    if not f.exists():
        return {}
    return json.loads(f.read_text())


def remember(command: str, secrets: list[str], cwd: str | None = None) -> None:
    data = load_remembered()
    data[_fingerprint(command, secrets, cwd)] = {"command": command.strip(), "secrets": sorted(secrets), "cwd": cwd or ""}
    _write_remembered(data)


def forget(fp: str) -> None:
    data = load_remembered()
    if data.pop(fp, None) is not None:
        _write_remembered(data)


def is_remembered(command: str, secrets: list[str], cwd: str | None = None) -> bool:
    return _fingerprint(command, secrets, cwd) in load_remembered()


# ---- pipeline ------------------------------------------------------------

async def decide(req: Request, metas: list[KeyMeta], *, model: DecisionModel | None,
                 human: HumanApprover | None, context: dict[str, Any] | None = None) -> Outcome:
    rule = evaluate(req.command, metas)
    if rule.decision == "deny":
        return Outcome(False, "rule", rule.reasons, rule)
    if rule.decision == "allow":
        return Outcome(True, "rule", rule.reasons, rule)

    # rule.decision == "ask"
    if not rule.danger and is_remembered(req.command, req.secrets, req.cwd):
        return Outcome(True, "remembered", ["you chose 'always allow' for this exact command"], rule)

    verdict: ModelVerdict | None = None
    if model is not None:
        try:
            # in a worker thread: inference/training must never freeze the daemon's event loop
            verdict = await asyncio.to_thread(model.judge, req, metas, rule, context or {})
        except Exception as e:  # a broken model must never approve anything
            verdict = ModelVerdict("review", False, {"error": f"{type(e).__name__}: {e}"})
        if verdict.verdict == "deny":
            return Outcome(False, "model", ["decision model flagged this request"], rule, verdict)
        if verdict.verdict == "approve" and verdict.trusted and not rule.danger:
            return Outcome(True, "model", ["decision model approved (fitted, routed auto)"], rule, verdict)

    if human is None:
        return Outcome(False, "none", rule.reasons + ["no approver configured (set up Telegram)"], rule, verdict)

    answer = await human.ask(req, rule, verdict)
    if answer == "always":
        if not rule.danger:
            remember(req.command, req.secrets, req.cwd)
        return Outcome(True, "human", ["approved by you (remembered)"], rule, verdict, answer)
    if answer == "approve":
        return Outcome(True, "human", ["approved by you"], rule, verdict, answer)
    why = "approval timed out" if answer == "timeout" else "denied by you"
    return Outcome(False, "human", [why], rule, verdict, answer)
