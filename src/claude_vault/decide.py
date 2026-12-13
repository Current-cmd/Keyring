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
import logging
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
    client: dict[str, Any] = field(default_factory=dict)
    # filled in by the vault (never by the caller): the program the command starts, see execenv.resolve_program
    program: dict[str, Any] | None = None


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


def _program_id(program: dict[str, Any] | None) -> list[Any]:
    p = program or {}
    return [p.get("path"), p.get("sha256")]


def _fingerprint(command: str, secrets: list[str], cwd: str | None = None,
                 program: dict[str, Any] | None = None) -> str:
    # tied to the folder too: "./deploy.sh" approved in one repo must not run elsewhere; and to the exact program
    # (path + hash when it isn't a system binary), so a swapped binary needs a fresh approval
    return hashlib.sha256(json.dumps([command.strip(), sorted(secrets), cwd or "", _program_id(program)])
                          .encode()).hexdigest()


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
    try:
        data = json.loads(f.read_text())
        if not isinstance(data, dict):
            raise ValueError("not an object")
        return data
    except (OSError, ValueError) as e:
        # a damaged file must not crash the request; treat it as "nothing remembered" (so: ask)
        logging.getLogger("claude-vault").warning("ignoring unreadable remembered.json: %s", e)
        return {}


def remember(command: str, secrets: list[str], cwd: str | None = None,
             program: dict[str, Any] | None = None) -> None:
    data = load_remembered()
    data[_fingerprint(command, secrets, cwd, program)] = {
        "command": command.strip(), "secrets": sorted(secrets), "cwd": cwd or "",
        "program": (program or {}).get("path")}
    _write_remembered(data)


def forget(fp: str) -> None:
    data = load_remembered()
    if data.pop(fp, None) is not None:
        _write_remembered(data)


def is_remembered(command: str, secrets: list[str], cwd: str | None = None,
                  program: dict[str, Any] | None = None) -> bool:
    return _fingerprint(command, secrets, cwd, program) in load_remembered()


# ---- pipeline ------------------------------------------------------------

async def decide(req: Request, metas: list[KeyMeta], *, model: DecisionModel | None,
                 human: HumanApprover | None, context: dict[str, Any] | None = None) -> Outcome:
    rule = evaluate(req.command, metas, req.program)
    if rule.decision == "deny":
        return Outcome(False, "rule", rule.reasons, rule)
    if rule.decision == "allow":
        return Outcome(True, "rule", rule.reasons, rule)

    # rule.decision == "ask"
    if not rule.danger and is_remembered(req.command, req.secrets, req.cwd, req.program):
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
        new_program = bool((context or {}).get("new_program"))
        if verdict.verdict == "approve" and verdict.trusted and not rule.danger and not new_program:
            return Outcome(True, "model", ["decision model approved (fitted, routed auto)"], rule, verdict)
        # a program never used with this key before always goes to you, whatever the model thinks

    if human is None:
        return Outcome(False, "none", rule.reasons + ["no approver configured (set up Telegram)"], rule, verdict)

    answer = await human.ask(req, rule, verdict)
    if answer == "always":
        if not rule.danger:
            remember(req.command, req.secrets, req.cwd, req.program)
        return Outcome(True, "human", ["approved by you (remembered)"], rule, verdict, answer)
    if answer == "approve":
        return Outcome(True, "human", ["approved by you"], rule, verdict, answer)
    why = "approval timed out" if answer == "timeout" else "denied by you"
    return Outcome(False, "human", [why], rule, verdict, answer)
