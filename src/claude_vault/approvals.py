"""CompositeApprover: one pending-approval table, answered from the Keyring app and/or Telegram.

Implements the ``HumanApprover`` protocol. Every request that needs a human is
registered in ``pending`` (visible through the admin API) and, when Telegram is
configured, also sent there. The FIRST answer from either side wins; the other
side is updated (the Telegram message is edited, the app sees it vanish).

Invariants kept from the rest of the vault:
  * "always" is refused for commands the rules flagged as dangerous
  * no answer before the deadline => "timeout" (which decide() turns into a deny)
"""

from __future__ import annotations

import asyncio
import secrets as pysecrets
import time
from dataclasses import asdict, dataclass, field
from typing import Any

from .decide import ModelVerdict, Request
from .policy import RuleResult

ANSWERS = ("approve", "deny", "always")


class ApprovalError(Exception):
    """Unknown/expired request, bad answer, or 'always' on a dangerous command."""


@dataclass
class Pending:
    id: str
    command: str
    secrets: list[str]
    reason: str
    cwd: str | None
    client: dict[str, Any]
    rule_decision: str
    rule_reasons: list[str]
    danger: bool
    model: dict[str, Any] | None
    created: float
    deadline: float
    telegram: bool
    future: "asyncio.Future[str]" = field(repr=False, default=None)  # type: ignore[assignment]

    def public(self) -> dict[str, Any]:
        d = {k: getattr(self, k) for k in self.__dataclass_fields__ if k != "future"}
        d["seconds_left"] = max(0.0, round(self.deadline - time.time(), 1))
        d["total_seconds"] = round(self.deadline - self.created, 1)
        return d


class CompositeApprover:
    def __init__(self, telegram: Any | None = None, timeout: float = 120) -> None:
        self.telegram = telegram
        self.timeout = float(timeout)
        self.pending: dict[str, Pending] = {}

    # ---- timeout is shared with the Telegram side ----------------------
    def set_timeout(self, seconds: float) -> None:
        self.timeout = float(seconds)
        if self.telegram is not None and hasattr(self.telegram, "timeout"):
            self.telegram.timeout = float(seconds)

    # ---- HumanApprover ---------------------------------------------------
    async def ask(self, req: Request, rule: RuleResult, model: ModelVerdict | None) -> str:
        loop = asyncio.get_running_loop()
        now = time.time()
        rid = pysecrets.token_hex(8)
        fut: asyncio.Future[str] = loop.create_future()
        p = Pending(id=rid, command=req.command, secrets=sorted(set(req.secrets)), reason=req.reason, cwd=req.cwd,
                    client=dict(req.client or {}), rule_decision=rule.decision, rule_reasons=list(rule.reasons),
                    danger=bool(rule.danger), model=asdict(model) if model else None, created=now,
                    deadline=now + self.timeout, telegram=self.telegram is not None, future=fut)
        self.pending[rid] = p
        tg_task = None
        if self.telegram is not None:
            tg_task = asyncio.create_task(self.telegram.ask(req, rule, model, external=fut))
        try:
            answer = await self._wait(p, fut, tg_task)
        finally:
            self.pending.pop(rid, None)
        if not fut.done():
            fut.set_result(answer)  # lets the Telegram message be edited ("timed out")
        if tg_task is not None:
            try:
                await asyncio.wait_for(tg_task, timeout=10)
            except Exception:
                tg_task.cancel()
        return answer

    async def _wait(self, p: Pending, fut: "asyncio.Future[str]", tg_task: "asyncio.Task | None") -> str:
        while True:
            left = p.deadline - time.time()
            if left <= 0:
                return "timeout"
            waiting: set[Any] = {fut}
            if tg_task is not None and not tg_task.done():
                waiting.add(tg_task)
            done, _ = await asyncio.wait(waiting, timeout=left, return_when=asyncio.FIRST_COMPLETED)
            if fut in done:
                return fut.result()
            if tg_task is not None and tg_task in done:
                try:
                    ans = tg_task.result()
                except Exception:
                    ans = "timeout"
                if ans != "timeout":
                    return ans  # answered on Telegram
                # Telegram gave up early (send failed): keep waiting for the app until the deadline
                tg_task = None
                continue
            if not done:
                return "timeout"

    # ---- admin API side ----------------------------------------------------
    def list(self) -> list[dict[str, Any]]:
        return [p.public() for p in sorted(self.pending.values(), key=lambda x: x.created)]

    def check(self, rid: str, answer: str) -> Pending:
        if answer not in ANSWERS:
            raise ApprovalError(f"answer must be one of {', '.join(ANSWERS)}")
        p = self.pending.get(rid)
        if p is None or p.future.done():
            raise ApprovalError("this request was already answered or has expired")
        if answer == "always" and p.danger:
            raise ApprovalError("'always allow' is not available for commands flagged as risky")
        return p

    def resolve(self, rid: str, answer: str) -> Pending:
        p = self.check(rid, answer)
        p.future.set_result(answer)
        return p
