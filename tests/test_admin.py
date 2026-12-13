"""Admin API + CompositeApprover. The peer check is injected; one test uses a real socket."""

import asyncio
import json

import httpx
import pytest
import uvicorn

from claude_vault import admin as adm
from claude_vault import paths, telegram as tg
from claude_vault.approvals import ApprovalError, CompositeApprover
from claude_vault.daemon import build_api, make_unix_socket
from claude_vault.decide import Request
from claude_vault.policy import RuleResult
from claude_vault.service import Vault

SECRET = "sk-SUPERSECRETVALUE-1234567890"
APP = ("cred:1000:42", 0)


class FakeNotifier:
    def __init__(self):
        self.msgs = []

    async def notify(self, text):
        self.msgs.append(text)

    @property
    def code(self):
        import re
        return re.search(r"Code: (\d{6})", self.msgs[-1]).group(1)


def make(telegram=None, peer=None, notifier=True):
    approver = CompositeApprover(telegram, timeout=3)
    vault = Vault(human=approver)
    vault.notifier = FakeNotifier() if notifier else None
    api = adm.build_admin_api(vault, approver, peer or (lambda uid, pid: (True, "")))
    return vault, approver, api


def client(api, peer=APP):
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=api, client=peer), base_url="http://admin")


def run(coro):
    return asyncio.run(coro)


def test_key_lifecycle_never_returns_value_and_is_audited():
    vault, _, api = make()

    async def go():
        async with client(api) as c:
            r = await c.post("/keys", json={"name": "OPENAI_API_KEY", "value": SECRET, "policy": "ask", "description": "d"})
            assert r.status_code == 200, r.text
            bodies = [r.text]
            bodies.append((await c.get("/keys")).text)
            r = await c.post("/keys/OPENAI_API_KEY/rotate", json={"value": SECRET + "2"})
            bodies.append(r.text)
            r = await c.patch("/keys/OPENAI_API_KEY", json={"policy": "deny"})  # tightening: no code
            assert r.json()["policy"] == "deny"
            bodies.append(r.text)
            r = await c.post("/keys/OPENAI_API_KEY/rename", json={"new_name": "OAI"})
            assert r.status_code == 428  # renaming needs a Telegram code now
            r = await c.post("/keys/OPENAI_API_KEY/rename", json={"new_name": "OAI", "code": vault.notifier.code})
            assert r.json()["name"] == "OAI"
            # bad requests must not echo the value either
            r = await c.post("/keys", json={"name": "lower", "value": SECRET})
            assert r.status_code == 400
            bodies.append(r.text)
            r = await c.post("/keys", json={"value": SECRET, "policy": "ask"})  # name missing -> 422
            assert r.status_code == 422
            bodies.append(r.text)
            r = await c.post("/keys", json={"name": "X" * 80, "value": SECRET})
            bodies.append(r.text)
            bodies.append((await c.get("/audit?limit=50")).text)
            assert (await c.delete("/keys/OAI")).status_code == 428
            assert (await c.delete(f"/keys/OAI?code={vault.notifier.code}")).status_code == 200
            assert (await c.get("/keys")).json() == []
            return bodies
    bodies = run(go())
    assert all(SECRET not in b for b in bodies)
    actions = [e.get("action") for e in vault.audit.iter() if e.get("event") == "admin"]
    assert actions == ["add", "rotate", "policy", "rename", "delete"]
    assert all(e.get("via") == "app" for e in vault.audit.iter() if e.get("event") == "admin")


def test_allowlist_check_flags_unsafe_pattern():
    _, _, api = make()

    async def go():
        async with client(api) as c:
            bad = (await c.post("/allowlist/check", json={"pattern": r"curl https://api\.x\.com/.*"})).json()
            good = (await c.post("/allowlist/check", json={"pattern": r"curl -sS https://api\.x\.com/v1/[a-z]+"})).json()
            return bad, good
    bad, good = run(go())
    assert not bad["safe"] and bad["problems"] and bad["suggestion"]
    assert good["safe"]


def test_peer_check_rejects_and_audits(monkeypatch):
    vault, _, api = make(peer=adm.default_peer_check)
    alerts = []

    async def fake_alert(text):
        alerts.append(text)
    vault.alert = fake_alert

    async def go():
        async with client(api, peer=("cred:1000:1", 0)) as c:  # pid 1 is not the app
            r1 = await c.get("/keys")
        async with client(api, peer=None) as c:
            r2 = await c.get("/keys")
        return r1, r2
    r1, r2 = run(go())
    assert r1.status_code == 403 and r2.status_code == 403
    denied = [e for e in vault.audit.iter() if e.get("event") == "admin_denied"]
    assert denied and alerts


def test_peer_rules():
    assert adm.is_keyring_app(["/usr/bin/python3", "-m", "keyring_app"])
    assert not adm.is_keyring_app(["curl", "--unix-socket", "x", "http://a/keys"])
    assert not adm.is_keyring_app(["/usr/bin/python3", "-c", "import keyring_app"])
    ok, _ = adm.default_peer_check(12345, 1)
    assert not ok


def test_real_socket_peercred_roundtrip():
    """Through a real unix socket, uvicorn exposes the real SO_PEERCRED to the check."""
    seen = []

    def peer(uid, pid):
        seen.append((uid, pid))
        return True, ""
    vault, _, api = make(peer=peer)

    async def go():
        import os
        sock = paths.admin_socket_path()
        listener = make_unix_socket(sock)
        srv = uvicorn.Server(uvicorn.Config(api, http=adm.PeerCredH11Protocol, log_level="error"))
        task = asyncio.create_task(srv.serve(sockets=[listener]))
        for _ in range(100):
            if srv.started:
                break
            await asyncio.sleep(0.02)
        try:
            async with httpx.AsyncClient(transport=httpx.AsyncHTTPTransport(uds=str(sock)), base_url="http://a") as c:
                r = await c.get("/health")
            assert (sock.stat().st_mode & 0o777) == 0o600
            return r, os.getuid(), os.getpid()
        finally:
            srv.should_exit = True
            await task
    r, uid, pid = run(go())
    assert r.status_code == 200 and seen[0] == (uid, pid)


def test_mcp_socket_has_no_admin_routes():
    vault = Vault()
    paths_ = {r.path for r in build_api(vault).routes}
    assert paths_ == {"/health", "/secrets", "/run", "/leak"}  # /leak only takes key names, never values
    admin_paths = {r.path for r in adm.build_admin_api(vault, CompositeApprover(), lambda u, p: (True, "")).routes}
    assert "/keys" in admin_paths and "/run" not in admin_paths


# ---- CompositeApprover -----------------------------------------------------------

@pytest.fixture(autouse=True)
def _no_issue_throttle(monkeypatch):
    from claude_vault import codes
    monkeypatch.setattr(codes, "ISSUE_EVERY_S", 0)


@pytest.fixture
def bot(monkeypatch):
    sent = []

    async def fake_call(client_, token, method, **params):
        sent.append((method, params))
        return {"message_id": len(sent)} if method == "sendMessage" else True
    monkeypatch.setattr(tg, "_call", fake_call)
    b = tg.TelegramBot("1:TOKEN", 7, approval_timeout_s=3)
    b.sent = sent
    return b


async def _wait_pending(approver, bot=None):
    for _ in range(100):
        await asyncio.sleep(0.01)
        if approver.pending and (bot is None or bot._pending):
            return next(iter(approver.pending))
    raise AssertionError("no pending request")


REQ = Request("make deploy", ["PROD_KEY"], "deploy", "/srv")


def test_app_alone_can_approve_and_lists_details():
    approver = CompositeApprover(None, timeout=3)

    async def go():
        t = asyncio.create_task(approver.ask(REQ, RuleResult("ask", ["needs approval"]), None))
        rid = await _wait_pending(approver)
        listed = approver.list()[0]
        approver.resolve(rid, "approve")
        return await t, listed
    ans, listed = run(go())
    assert ans == "approve" and listed["command"] == "make deploy" and listed["secrets"] == ["PROD_KEY"]
    assert listed["cwd"] == "/srv" and 0 < listed["seconds_left"] <= 3 and not approver.pending


def test_timeout_denies_path():
    approver = CompositeApprover(None, timeout=0.2)
    assert run(approver.ask(REQ, RuleResult("ask", []), None)) == "timeout"


def test_always_refused_for_danger_but_deny_still_works():
    approver = CompositeApprover(None, timeout=3)

    async def go():
        t = asyncio.create_task(approver.ask(REQ, RuleResult("ask", ["risky"], danger=True), None))
        rid = await _wait_pending(approver)
        with pytest.raises(ApprovalError):
            approver.resolve(rid, "always")
        approver.resolve(rid, "deny")
        return await t
    assert run(go()) == "deny"


def test_always_refused_over_http():
    vault, approver, api = make()

    async def go():
        t = asyncio.create_task(approver.ask(REQ, RuleResult("ask", ["risky"], danger=True), None))
        rid = await _wait_pending(approver)
        async with client(api) as c:
            r = await c.post(f"/approvals/{rid}/answer", json={"answer": "always"})
            assert r.status_code == 409
            assert (await c.get("/approvals")).json()["pending"][0]["danger"] is True
            r = await c.post(f"/approvals/{rid}/answer", json={"answer": "deny"})
            assert r.status_code == 200
            r = await c.post(f"/approvals/{rid}/answer", json={"answer": "deny"})
            assert r.status_code == 409
        return await t
    assert run(go()) == "deny"


def test_first_answer_wins_app_first(bot):
    approver = CompositeApprover(bot, timeout=3)

    async def go():
        t = asyncio.create_task(approver.ask(REQ, RuleResult("ask", []), None))
        rid = await _wait_pending(approver, bot)
        approver.resolve(rid, "approve")
        ans = await t
        # a late Telegram press finds nothing pending
        return ans
    assert run(go()) == "approve"
    last = bot.sent[-1]
    assert last[0] == "editMessageText" and "Approved" in last[1]["text"] and "Keyring app" in last[1]["text"]


def test_first_answer_wins_telegram_first(bot):
    approver = CompositeApprover(bot, timeout=3)

    async def go():
        t = asyncio.create_task(approver.ask(REQ, RuleResult("ask", []), None))
        rid = await _wait_pending(approver, bot)
        trid = next(iter(bot._pending))
        bot._handle_update({"update_id": 1, "callback_query": {"id": "c", "from": {"id": 7}, "data": f"d:{trid}",
                                                               "message": {"chat": {"id": 7}}}})
        ans = await t
        with pytest.raises(ApprovalError):
            approver.resolve(rid, "approve")  # the app side is gone
        return ans
    assert run(go()) == "deny"
    assert "Denied" in bot.sent[-1][1]["text"]


def test_telegram_send_failure_still_allows_app(monkeypatch):
    async def boom(client_, token, method, **params):
        raise tg.TelegramError("down")
    monkeypatch.setattr(tg, "_call", boom)
    approver = CompositeApprover(tg.TelegramBot("1:T", 7, 3), timeout=3)

    async def go():
        t = asyncio.create_task(approver.ask(REQ, RuleResult("ask", []), None))
        rid = await _wait_pending(approver)
        await asyncio.sleep(0.1)
        approver.resolve(rid, "approve")
        return await t
    assert run(go()) == "approve"


def test_audit_and_settings_endpoints():
    vault, approver, api = make()

    async def go():
        async with client(api) as c:
            await c.post("/keys", json={"name": "K1", "value": SECRET})
            a = (await c.get("/audit?filter=changes")).json()
            v = (await c.get("/audit/verify")).json()
            s = (await c.post("/settings/timeout", json={"seconds": 5})).json()
            m = (await c.get("/model")).json()
            t = await c.post("/settings/telegram-test")
            return a, v, s, m, t
    a, v, s, m, t = run(go())
    assert a["rows"][0]["action"] == "add" and v["ok"] and s["approval_timeout_s"] == 15
    assert approver.timeout == 15 and m["available"] is False and t.status_code == 200
    assert SECRET not in json.dumps([a, v, s, m])


# ---- out-of-band authorisation ---------------------------------------------------------

def test_app_cannot_approve_without_code_and_code_is_bound_single_use():
    vault, approver, api = make()
    note = vault.notifier

    async def go():
        t = asyncio.create_task(approver.ask(REQ, RuleResult("ask", []), None))
        t2 = asyncio.create_task(approver.ask(Request("other", ["K2"]), RuleResult("ask", []), None))
        for _ in range(100):
            await asyncio.sleep(0.01)
            if len(approver.pending) == 2:
                break
        rid, rid2 = list(approver.pending)
        async with client(api) as c:
            r = await c.post(f"/approvals/{rid}/answer", json={"answer": "approve"})
            assert r.status_code == 428 and approver.pending  # no code -> code sent, nothing approved
            code = note.code
            assert "make deploy" in note.msgs[-1]
            r = await c.post(f"/approvals/{rid}/answer", json={"answer": "approve", "code": "000000" if code != "000000" else "111111"})
            assert r.status_code == 403 and rid in approver.pending
            # bound to the request: the code for rid doesn't work for rid2
            r = await c.post(f"/approvals/{rid2}/answer", json={"answer": "approve", "code": code})
            assert r.status_code in (403,) and rid2 in approver.pending
            # bound to the answer: "always" can't reuse the "approve" code
            r = await c.post(f"/approvals/{rid}/answer", json={"answer": "always", "code": code})
            assert r.status_code == 403
            r = await c.post(f"/approvals/{rid}/answer", json={"answer": "approve", "code": code})
            assert r.status_code == 200, r.text
            # deny never needs a code
            r = await c.post(f"/approvals/{rid2}/answer", json={"answer": "deny"})
            assert r.status_code == 200
        return await t, await t2
    assert run(go()) == ("approve", "deny")


def test_code_single_use_and_three_attempts():
    from claude_vault.codes import CodeError, CodeGate
    g = CodeGate()
    c = g.issue("b1")
    g.verify("b1", c)
    with pytest.raises(CodeError):
        g.verify("b1", c)  # used
    c = g.issue("b2")
    bad = "000000" if c != "000000" else "111111"
    for _ in range(3):
        with pytest.raises(CodeError):
            g.verify("b2", bad)
    with pytest.raises(CodeError):
        g.verify("b2", c)  # locked out after 3 wrong attempts
    g2 = CodeGate(ttl=0.0)
    c = g2.issue("b3")
    with pytest.raises(CodeError):
        g2.verify("b3", c)  # expired


def test_approval_refused_when_telegram_not_configured():
    vault, approver, api = make(notifier=False)

    async def go():
        t = asyncio.create_task(approver.ask(REQ, RuleResult("ask", []), None))
        rid = await _wait_pending(approver)
        async with client(api) as c:
            r = await c.post(f"/approvals/{rid}/answer", json={"answer": "approve"})
            assert r.status_code == 403 and "Telegram" in r.json()["error"]
            r = await c.post(f"/approvals/{rid}/answer", json={"answer": "deny"})
            assert r.status_code == 200
        return await t
    assert run(go()) == "deny"


def test_loosening_needs_code_tightening_does_not():
    vault, _, api = make()
    note = vault.notifier
    vault.store.add("A", "v1", policy="deny")
    vault.store.add("B", "v2", policy="allow", allow_cmd=r"echo hi")
    vault.store.add("C", "v3", policy="ask")

    async def go():
        async with client(api) as c:
            # deny -> ask: loosening
            r = await c.patch("/keys/A", json={"policy": "ask"})
            assert r.status_code == 428 and vault.store.get("A").policy == "deny"
            code = note.code
            # code bound to the exact payload: a different change can't use it
            r = await c.patch("/keys/A", json={"policy": "allow", "code": code})
            assert r.status_code in (403, 428) and vault.store.get("A").policy == "deny"
            r = await c.patch("/keys/A", json={"policy": "ask"})
            code = note.code
            r = await c.patch("/keys/A", json={"policy": "ask", "code": code})
            assert r.status_code == 200 and vault.store.get("A").policy == "ask"
            r = await c.patch("/keys/A", json={"policy": "ask", "code": code})  # replay
            assert r.status_code == 200  # no longer a loosening (already ask): nothing to authorise
            # changing/removing an allowlist on an allow key: loosening
            assert (await c.patch("/keys/B", json={"allow_cmd": ""})).status_code == 428
            assert vault.store.get("B").allow_cmd == "echo hi"
            # tightening and harmless edits: no code
            assert (await c.patch("/keys/B", json={"policy": "ask"})).status_code == 200
            assert (await c.patch("/keys/B", json={"policy": "deny", "description": "x"})).status_code == 200
            assert (await c.post("/keys/C/rename", json={"new_name": "C2"})).status_code == 428  # needs a code
            r = await c.post("/keys/C/rename", json={"new_name": "C2", "code": note.code})
            assert r.status_code == 200
            assert (await c.post("/keys/C2/rotate", json={"value": "n"})).status_code == 200
            assert (await c.post("/keys", json={"name": "D", "value": "v", "policy": "ask"})).status_code == 200
            assert (await c.post("/keys", json={"name": "E", "value": "v", "policy": "deny"})).status_code == 200
            assert (await c.delete("/keys/D")).status_code == 428  # needs a code
            assert (await c.delete(f"/keys/D?code={note.code}")).status_code == 200
            # adding an allow key needs a code
            body = {"name": "F", "value": SECRET, "policy": "allow", "allow_cmd": "echo hi"}
            assert (await c.post("/keys", json=body)).status_code == 428
            assert not vault.store.exists("F")
            r = await c.post("/keys", json={**body, "code": note.code})
            assert r.status_code == 200 and vault.store.get("F").policy == "allow"
            assert SECRET not in "".join(note.msgs)
    run(go())
    assert sum("loosened" in m for m in note.msgs) >= 2  # every loosening is alerted on Telegram


def test_loosening_refused_without_telegram():
    vault, _, api = make(notifier=False)
    vault.store.add("A", "v1", policy="deny")

    async def go():
        async with client(api) as c:
            r = await c.patch("/keys/A", json={"policy": "allow"})
            assert r.status_code == 403 and "Telegram" in r.json()["error"]
            r = await c.post("/keys", json={"name": "Z", "value": "v", "policy": "allow"})
            assert r.status_code == 403
            assert (await c.patch("/keys/A", json={"description": "ok"})).status_code == 200
    run(go())
    assert vault.store.get("A").policy == "deny"


def test_leak_endpoint_alerts_once_a_minute_for_known_keys_only():
    vault, _, _ = make()
    vault.store.add("K", SECRET, policy="ask")
    api = build_api(vault)

    async def go():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=api), base_url="http://x") as c:
            await c.post("/leak", json={"tool": "Bash", "keys": ["NOPE"]})
            await c.post("/leak", json={"tool": "Bash", "keys": ["K"]})
            await c.post("/leak", json={"tool": "Bash", "keys": ["K"]})
    run(go())
    assert len(vault.notifier.msgs) == 1 and "K" in vault.notifier.msgs[0]
    leaks = [e for e in vault.audit.iter() if e.get("event") == "leak"]
    assert [e["secrets"] for e in leaks] == [["K"], ["K"]]
