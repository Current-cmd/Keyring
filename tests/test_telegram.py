"""Telegram bot logic with the HTTP API mocked out (no network)."""

import asyncio

import pytest

from claude_vault import telegram as tg
from claude_vault.decide import Request
from claude_vault.policy import RuleResult

ME = 424242
STRANGER = 999


@pytest.fixture
def bot(monkeypatch):
    sent = []

    async def fake_call(client, token, method, **params):
        sent.append((method, params))
        if method == "sendMessage":
            return {"message_id": len(sent)}
        return True

    monkeypatch.setattr(tg, "_call", fake_call)
    b = tg.TelegramBot("123:SECRET-TOKEN", ME, approval_timeout_s=2)
    b.sent = sent
    return b


def _press(bot, user, data, chat=None):
    return bot._handle_update({"update_id": 1, "callback_query": {
        "id": "cq1", "from": {"id": user}, "data": data,
        "message": {"chat": {"id": chat if chat is not None else user}}}})


async def _ask_and_press(bot, user, action, rule=None):
    rule = rule or RuleResult("ask", ["needs approval"])
    task = asyncio.create_task(bot.ask(Request("make deploy", ["PROD_KEY"], "deploy", "/srv"), rule, None))
    for _ in range(50):
        await asyncio.sleep(0.01)
        if bot._pending:
            break
    rid = next(iter(bot._pending))
    ack = _press(bot, user, f"{action}:{rid}")
    if user != ME:
        bot._pending[rid].set_result("deny")  # let the test finish
    return await task, ack


def test_approve(bot):
    ans, ack = asyncio.run(_ask_and_press(bot, ME, "a"))
    assert ans == "approve" and ack[1] == "Done"
    method, params = bot.sent[0]
    assert method == "sendMessage" and params["chat_id"] == ME
    assert "PROD_KEY" in params["text"] and "make deploy" in params["text"]
    assert bot.sent[-1][0] == "editMessageText" and "Approved" in bot.sent[-1][1]["text"]


def test_deny_and_always(bot):
    assert asyncio.run(_ask_and_press(bot, ME, "d"))[0] == "deny"
    assert asyncio.run(_ask_and_press(bot, ME, "w"))[0] == "always"


def test_stranger_cannot_approve(bot):
    ans, ack = asyncio.run(_ask_and_press(bot, STRANGER, "a"))
    assert ans == "deny" and ack[1] == "Not authorised"


def test_timeout_denies(bot):
    async def go():
        return await bot.ask(Request("x", ["K"]), RuleResult("ask", []), None)
    assert asyncio.run(go()) == "timeout"
    assert "Timed out" in bot.sent[-1][1]["text"]


def test_no_always_button_for_dangerous(bot):
    async def go():
        t = asyncio.create_task(bot.ask(Request("echo $K", ["K"]), RuleResult("ask", ["looks risky"], danger=True), None))
        await asyncio.sleep(0.05)
        bot._pending[next(iter(bot._pending))].set_result("deny")
        return await t
    asyncio.run(go())
    kb = bot.sent[0][1]["reply_markup"]["inline_keyboard"]
    assert all("w:" not in b["callback_data"] for row in kb for b in row)


def test_token_never_in_messages(bot):
    asyncio.run(bot.notify("hello"))
    assert all("SECRET-TOKEN" not in str(p) for _, p in bot.sent)


def test_vault_uses_telegram_for_ask(bot, tmp_path):
    from claude_vault.service import Vault
    from claude_vault.store import Store
    Store().add("PROD_KEY", "very-secret-prod-value", policy="ask")
    v = Vault(human=bot, notifier=bot)

    async def go():
        t = asyncio.create_task(v.run_with_secrets(Request("echo ok", ["PROD_KEY"], "check", str(tmp_path))))
        for _ in range(100):
            await asyncio.sleep(0.01)
            if bot._pending:
                break
        _press(bot, ME, f"a:{next(iter(bot._pending))}")
        return await t
    res = asyncio.run(go())
    assert res["ok"] and res["decided_by"] == "human" and res["stdout"].strip() == "ok"
    assert all("very-secret-prod-value" not in str(p) for _, p in bot.sent)
