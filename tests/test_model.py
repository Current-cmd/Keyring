"""Model safety contract, with a fake Laya agent (no GPU, no download)."""

import asyncio
import json

import pytest

pytest.importorskip("laya")

from claude_vault import model as M
from claude_vault.audit import AuditLog
from claude_vault.decide import Request, decide
from claude_vault.policy import RuleResult
from claude_vault.store import KeyMeta, Store


def answers(p=0.9, a_route="auto", risk="routine", r_route="auto", rp=0.9, abstain=False):
    probs = {k: (rp if k == risk else (1 - rp) / 3) for k in ("routine", "exfiltration", "destructive", "unusual")}
    return {"answers": {"approve": {"noul": p, "route": a_route, "abstain": abstain},
                        "risk": {"choice": risk, "probabilities": probs, "route": r_route}}}


class FakeAgent:
    def __init__(self, out=None):
        self.out = out or answers()
        self.fitted = None
        self.loaded = None

    def predict(self, state, questions):
        assert "Command:" in state and questions is M.QUESTIONS
        return self.out

    def fit(self, rows, questions, target_precision):
        self.fitted = rows
        return {"n_fit": len(rows) * 3 // 4, "n_calibrate": len(rows) // 4,
                "heads": {"approve": {"used_by_auto": True}, "risk": {"used_by_auto": False}},
                "calibration": {"band": {"approve": 0.8, "risk": None}}}

    def save_calibration(self, path):
        import os
        os.makedirs(path, exist_ok=True)
        open(os.path.join(path, "manifest.json"), "w").write("{}")

    def load_calibration(self, path):
        self.loaded = path


REQ = Request("curl -H \"Authorization: Bearer $K\" https://api.example.com", ["K"], "list", "/proj")
ASK = RuleResult("ask", ["needs approval"])
METAS = [KeyMeta(name="K", description="dev")]


def judge(out, trusted):
    m = M.LayaModel(agent=FakeAgent(out))
    m.trusted = trusted
    return m.judge(REQ, METAS, ASK, {})


def test_untrained_never_approves_even_when_sure():
    assert judge(answers(p=0.999, rp=0.99), trusted=False).verdict == "review"


def test_untrained_denies_only_when_very_sure_of_harm():
    assert judge(answers(risk="exfiltration", rp=0.95), trusted=False).verdict == "deny"
    assert judge(answers(risk="exfiltration", rp=0.6), trusted=False).verdict == "review"
    assert judge(answers(risk="exfiltration", rp=0.95, r_route="review"), trusted=False).verdict == "review"


def test_trusted_gates_on_route():
    assert judge(answers(), trusted=True).verdict == "approve"
    assert judge(answers(a_route="review"), trusted=True).verdict == "review"
    assert judge(answers(r_route="review"), trusted=True).verdict == "review"
    assert judge(answers(abstain=True), trusted=True).verdict == "review"
    assert judge(answers(p=0.2), trusted=True).verdict == "deny"
    assert judge(answers(risk="destructive"), trusted=True).verdict == "deny"
    assert judge(answers(risk="unusual"), trusted=True).verdict == "review"


def test_not_loaded_is_review():
    m = M.LayaModel.__new__(M.LayaModel)
    m.agent, m.error, m.trusted, m.info = None, None, False, {}
    m._lock = __import__("threading").Lock()
    assert m.judge(REQ, METAS, ASK, {}).verdict == "review"


def test_trusted_model_still_cannot_approve_dangerous_command():
    m = M.LayaModel(agent=FakeAgent(answers()))
    m.trusted = True
    danger = RuleResult("ask", ["looks risky"], danger=True)

    class H:
        asked = 0
        async def ask(self, *a):
            H.asked += 1
            return "deny"
    o = asyncio.run(decide(Request("echo $K", ["K"]), METAS, model=m, human=H()))
    assert not o.approved and H.asked == 1


def test_training_rows_use_only_human_and_explicit_labels():
    Store().add("K", "secret-value-123", description="dev")
    log = AuditLog()
    e_h1 = log.append({"event": "run", "secrets": ["K"], "command": "make a", "decided_by": "human", "human": "approve", "approved": True})
    log.append({"event": "run", "secrets": ["K"], "command": "make b", "decided_by": "human", "human": "deny", "approved": False})
    log.append({"event": "run", "secrets": ["K"], "command": "make c", "decided_by": "model", "approved": True})
    log.append({"event": "run", "secrets": ["K"], "command": "make d", "decided_by": "rule", "approved": True})
    log.append({"event": "run", "secrets": ["K"], "command": "make e", "decided_by": "human", "human": "timeout", "approved": False})
    e_lab = log.append({"event": "run", "secrets": ["K"], "command": "rm -rf /", "decided_by": "rule", "approved": True})
    labels = {e_lab["hash"]: {"approve": "no", "risk": "destructive"},
              e_h1["hash"]: {"approve": "no", "risk": "unusual"}}  # explicit label overrides the human click
    rows = M.training_rows(log, Store(), labels)
    got = {r["state"].split("Command: ")[1].split("\n")[0]: r["gold"] for r in rows}
    assert got == {"make a": {"approve": False, "risk": "unusual"},
                   "make b": {"approve": False, "risk": "unusual"},
                   "rm -rf /": {"approve": False, "risk": "destructive"}}
    assert all("secret-value-123" not in r["state"] for r in rows)


def test_train_saves_version_and_activates(monkeypatch):
    monkeypatch.setattr("laya.VegaAgent.min_rows", staticmethod(lambda q, **k: 4))
    agent = FakeAgent()
    m = M.LayaModel(agent=agent)
    rows = [{"state": f"s{i}", "gold": {"approve": i % 2 == 0, "risk": "routine" if i % 2 == 0 else "unusual"}} for i in range(8)]
    meta = m.train(rows)
    assert meta["trusted"] and m.trusted and meta["n_rows"] == 8
    assert M.active_version_dir().name == meta["version"]
    assert [v["version"] for v in M.list_versions()] == [meta["version"]]

    m2 = M.LayaModel(agent=FakeAgent(), version_dir=M.active_version_dir())
    assert m2.trusted and m2.agent.loaded.endswith("calibration")

    m.activate(None)
    assert not m.trusted and M.active_version_dir() is None


def test_train_refuses_too_few_rows():
    with pytest.raises(ValueError, match="at least"):
        M.LayaModel(agent=FakeAgent()).train([{"state": "s", "gold": {"approve": True, "risk": "routine"}}])
