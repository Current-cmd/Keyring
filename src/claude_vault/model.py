"""Laya decision model (github.com/nandhakishorm/laya).

Safety contract (enforced here and in decide.py, both tested):
* Untrained (zero-shot) Laya is advisory only: it can escalate to you or deny a
  request it is very sure is exfiltration/destructive, but it can NEVER approve.
  Measured on this machine, zero-shot Laya scored an exfiltration command 0.80
  "approve" - fine as a hint, not as a gate.
* After `fit` on your own decisions it may auto-approve, but only when Laya's own
  calibrated `route` is "auto" for both questions and the fitted band holds.
* Rules always run first; the model never sees or overrides a rule `deny`, and
  commands flagged dangerous always go to a human.
"""

from __future__ import annotations

import json
import logging
import os
import re
import shutil
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import paths
from .decide import ModelVerdict, Request
from .policy import RuleResult
from .store import KeyMeta

log = logging.getLogger("claude-vault.model")

QUESTIONS: dict[str, Any] = {
    "approve": {"type": "noul",
                "instructions": "Is this a routine, legitimate use of this API key, consistent with how it is normally used?"},
    "risk": {"type": "choice", "instructions": "What kind of request is this?",
             "criteria": {"routine": "normal API call, test, build or deploy step",
                          "exfiltration": "prints, encodes, uploads or sends the key somewhere it should not go",
                          "destructive": "deletes or damages data, accounts or infrastructure",
                          "unusual": "odd for this key or folder, but not clearly harmful"}},
}
HARMFUL = ("exfiltration", "destructive")
ZERO_SHOT_DENY_P = 0.85  # untrained model may only deny when this sure of a harmful class


def models_dir() -> Path:
    return paths.data_dir() / "laya"


def state_text(command: str, secrets: list[str], descriptions: dict[str, str], cwd: str | None,
               reason: str, context: dict[str, Any] | None = None, when: str | None = None) -> str:
    """The text Laya reads. Built the same way at decision time and at training time."""
    context = context or {}
    keys = ", ".join(f"{n} ({descriptions.get(n) or 'no description'})" for n in sorted(set(secrets)))
    # local hour both at training time (from the UTC audit timestamp) and at decision time
    try:
        dt = datetime.fromisoformat(when).astimezone() if when else datetime.now()
    except ValueError:
        dt = datetime.now()
    hour = f"{dt.hour:02d}"
    return (f"Keys: {keys}\n"
            f"Command: {command}\n"
            f"Folder: {cwd or '?'}\n"
            f"Reason given: {reason or '(none)'}\n"
            f"Hour of day: {hour}\n"
            f"Requests in last 10 minutes: {context.get('requests_last_10min', 0)}\n"
            f"First use from this folder: {'yes' if context.get('new_location') else 'no'}")


class LayaModel:
    """Loads Laya in a background thread so the daemon starts instantly."""

    def __init__(self, reader: str = "0.8b", version_dir: Path | None = None, agent: Any = None) -> None:
        self.reader = reader
        self.version_dir = version_dir
        self.agent = agent
        self.trusted = False
        self.info: dict[str, Any] = {}
        self.error: str | None = None
        self._lock = threading.Lock()
        if agent is not None:
            self._install_calibration()
        else:
            threading.Thread(target=self._load, name="laya-load", daemon=True).start()

    # ---- loading ------------------------------------------------------
    def _load(self) -> None:
        try:
            import laya
            t = time.time()
            agent = laya.Agent() if self.reader in ("", "0.8b") else laya.Agent(vegaml=self.reader)
            with self._lock:
                self.agent = agent
                self._install_calibration()
            log.info("Laya loaded in %.1fs (trusted=%s)", time.time() - t, self.trusted)
        except Exception as e:
            self.error = f"{type(e).__name__}: {e}"
            log.warning("Laya failed to load: %s", self.error)

    def _install_calibration(self) -> None:
        self.trusted = False
        self.info = {}
        vd = self.version_dir
        if vd is None or not vd.exists():
            return
        self.agent.load_calibration(str(vd / "calibration"))
        meta = json.loads((vd / "meta.json").read_text())
        self.info = meta
        self.trusted = bool(meta.get("trusted"))

    @property
    def ready(self) -> bool:
        return self.agent is not None

    # ---- judging -------------------------------------------------------
    def judge(self, req: Request, metas: list[KeyMeta], rule: RuleResult, context: dict[str, Any]) -> ModelVerdict:
        if self.agent is None:
            return ModelVerdict("review", False, {"status": self.error or "model still loading"})
        s = state_text(req.command, req.secrets, {m.name: m.description for m in metas}, req.cwd, req.reason, context)
        with self._lock:
            t = time.perf_counter()
            out = self.agent.predict(s, QUESTIONS)
            ms = (time.perf_counter() - t) * 1000
        a, r = out["answers"]["approve"], out["answers"]["risk"]
        p = float(a.get("noul") or 0.0)
        risk, rprobs = r.get("choice"), r.get("probabilities") or {}
        details = {"p_approve": round(p, 3), "approve_route": a.get("route"), "abstain": a.get("abstain"),
                   "risk": risk, "risk_p": round(float(rprobs.get(risk, 0.0)), 3), "risk_route": r.get("route"),
                   "ms": round(ms), "version": self.info.get("version")}
        harmful_sure = risk in HARMFUL and r.get("route") == "auto"

        if not self.trusted:
            if harmful_sure and rprobs.get(risk, 0) >= ZERO_SHOT_DENY_P:
                return ModelVerdict("deny", False, details)
            return ModelVerdict("review", False, details)

        if harmful_sure:
            return ModelVerdict("deny", True, details)
        if a.get("route") == "auto" and not a.get("abstain"):
            if p < 0.5:
                return ModelVerdict("deny", True, details)
            if risk == "routine" and r.get("route") == "auto":
                return ModelVerdict("approve", True, details)
        return ModelVerdict("review", True, details)

    # ---- training ------------------------------------------------------
    def train(self, rows: list[dict[str, Any]]) -> dict[str, Any]:
        """Fit heads + calibration on labelled rows, save a new version, activate it."""
        import laya
        if self.agent is None:
            raise RuntimeError(self.error or "model still loading, try again in a minute")
        need = laya.VegaAgent.min_rows(QUESTIONS)
        if len(rows) < need:
            raise ValueError(f"need at least {need} labelled requests, have {len(rows)}")
        with self._lock:
            report = self.agent.fit(rows, questions=QUESTIONS, target_precision=0.95)
            band = (report.get("calibration") or {}).get("band") or {}
            heads = report.get("heads") or {}
            served = [q for q, h in heads.items() if (h or {}).get("used_by_auto")]
            trusted = band.get("approve") is not None and "approve" in served
            version = datetime.now(timezone.utc).strftime("v%Y%m%d-%H%M%S")
            vd = models_dir() / version
            paths.ensure_private_dir(vd)
            self.agent.save_calibration(str(vd / "calibration"))
            meta = {"version": version, "trained_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    "n_rows": len(rows), "n_fit": report.get("n_fit"), "n_calibrate": report.get("n_calibrate"),
                    "served": served, "band": band, "trusted": trusted,
                    "labels": {"approve_yes": sum(1 for r in rows if r["gold"]["approve"]),
                               "approve_no": sum(1 for r in rows if not r["gold"]["approve"])}}
            (vd / "meta.json").write_text(json.dumps(meta, indent=1, default=str))
            (models_dir() / "ACTIVE").write_text(version)
            self.version_dir = vd
            self.info, self.trusted = meta, trusted
        return meta

    def activate(self, version: str | None) -> None:
        """Switch to a saved version, or None for the untrained model."""
        with self._lock:
            if version is None:
                (models_dir() / "ACTIVE").unlink(missing_ok=True)
                self.version_dir = None
                if self.agent is not None and hasattr(self.agent, "clear_calibration"):
                    self.agent.clear_calibration()
                self.trusted, self.info = False, {}
                if self.agent is not None and not hasattr(self.agent, "clear_calibration"):
                    # reload a clean agent in the background
                    self.agent = None
                    threading.Thread(target=self._load, daemon=True).start()
                return
            if not re.fullmatch(r"v\d{8}-\d{6}", version):
                raise ValueError(f"invalid version name {version!r}")
            vd = models_dir() / version
            if not (vd / "meta.json").exists():
                raise ValueError(f"no such version {version}")
            self.version_dir = vd
            (models_dir() / "ACTIVE").write_text(version)
            if self.agent is not None:
                self._install_calibration()


def list_versions() -> list[dict[str, Any]]:
    out = []
    d = models_dir()
    if d.exists():
        for vd in sorted(d.iterdir(), reverse=True):
            if (vd / "meta.json").exists():
                out.append(json.loads((vd / "meta.json").read_text()))
    return out


def active_version_dir() -> Path | None:
    f = models_dir() / "ACTIVE"
    if f.exists():
        vd = models_dir() / f.read_text().strip()
        if vd.exists():
            return vd
    return None


def load_model(cfg: dict[str, Any]) -> LayaModel:
    import laya  # noqa: F401  (raise ImportError early if the extra isn't installed)
    if os.environ.get("CLAUDE_VAULT_OFFLINE", "1") == "1" and _weights_cached():
        os.environ.setdefault("HF_HUB_OFFLINE", "1")
    return LayaModel(reader=cfg.get("model", {}).get("reader", "0.8b"), version_dir=active_version_dir())


def _weights_cached() -> bool:
    hub = Path(os.environ.get("HF_HOME", Path.home() / ".cache" / "huggingface")) / "hub"
    return hub.exists() and any(hub.glob("models--*"))


# ---- training rows from your own decisions ---------------------------------

def training_rows(audit, store, labels: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    """Explicit UI labels win; otherwise your Telegram/UI approve/deny decisions are used.
    Rule/model/remembered decisions are never used as labels (no self-training)."""
    descs = {m.name: m.description for m in store.list()}
    rows = []
    for e in audit.iter():
        if e.get("event") != "run":
            continue
        lab = labels.get(e.get("hash"))
        if lab:
            approve = lab["approve"] == "yes"
            risk = lab.get("risk") or ("routine" if approve else "unusual")
        elif e.get("decided_by") == "human" and e.get("human") in ("approve", "always", "deny"):
            approve = e["human"] != "deny"
            risk = "routine" if approve else "unusual"
        else:
            continue
        s = state_text(e.get("command", ""), e.get("secrets", []), descs, e.get("cwd"), e.get("reason", ""),
                       e.get("context"), e.get("ts"))
        rows.append({"state": s, "gold": {"approve": approve, "risk": "routine" if approve else (risk if risk != "routine" else "unusual")}})
    return rows


# ---- UI + CLI ----------------------------------------------------------------

from fastapi import Request as HTTPRequest  # noqa: E402  (module level: annotations are strings here)


def add_ui_routes(app, vault, render, back) -> None:
    from fastapi import Form
    from fastapi.responses import HTMLResponse

    from .web import _labels

    @app.get("/model", response_class=HTMLResponse)
    async def model_page(request: HTTPRequest):
        m = vault.model
        rows = training_rows(vault.audit, vault.store, _labels())
        try:
            import laya
            need = laya.VegaAgent.min_rows(QUESTIONS)
        except Exception:
            need = 30
        recent = [e for e in vault.audit.iter() if e.get("event") == "run" and e.get("decided_by") == "model"][-20:][::-1]
        return render(request, "model.html", m=m, rows=len(rows), need=need, versions=list_versions(),
                      yes=sum(1 for r in rows if r["gold"]["approve"]), no=sum(1 for r in rows if not r["gold"]["approve"]),
                      recent=recent)

    @app.post("/model/train")
    async def train():
        import asyncio
        m = vault.model
        if m is None:
            return back("/model", err="Model not loaded")
        rows = training_rows(vault.audit, vault.store, _labels())
        try:
            meta = await asyncio.to_thread(m.train, rows)
        except Exception as e:
            return back("/model", err=f"Training failed: {e}")
        vault.log_admin("model-train", meta["version"], trusted=meta["trusted"], n_rows=meta["n_rows"], via="ui")
        msg = (f"Trained {meta['version']} on {meta['n_rows']} decisions. "
               + ("Auto-approval is ON for routine requests." if meta["trusted"]
                  else "Not confident enough yet for auto-approval – keep labelling; it will still flag risky requests."))
        await vault.alert(f"🧠 claude-vault model retrained: {msg}")
        return back("/model", msg=msg)

    @app.post("/model/activate")
    async def activate(version: str = Form("")):
        m = vault.model
        if m is None:
            return back("/model", err="Model not loaded")
        try:
            m.activate(version or None)
        except ValueError as e:
            return back("/model", err=str(e))
        vault.log_admin("model-activate", version or "untrained", via="ui")
        return back("/model", msg=f"Active model: {version or 'untrained (advisory only)'}")


def cmd_train(a):
    import laya  # noqa: F401
    from .audit import AuditLog
    from .store import Store
    from .web import _labels
    rows = training_rows(AuditLog(), Store(), _labels())
    print(f"{len(rows)} labelled decisions available")
    print("Loading Laya (this can take a minute)…")
    m = LayaModel(agent=laya.Agent(), version_dir=active_version_dir())
    meta = m.train(rows)
    print(json.dumps(meta, indent=1, default=str))
    print("Restart the daemon to use it: systemctl --user restart claude-vault")


def register_cli(sub) -> None:
    s = sub.add_parser("train", help="fit the Laya decision model on your past decisions")
    s.set_defaults(fn=cmd_train)
