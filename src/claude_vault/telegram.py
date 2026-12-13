"""Telegram bot: alerts + one-tap approvals.

* Outbound long-polling only (getUpdates) - no inbound port, no webhook.
* Talks to exactly one private chat (yours). Updates from any other chat or user
  are ignored.
* The bot token lives in the OS keyring, never in a file or a log line.
* Messages contain key *names* and the command text, never key values.
"""

from __future__ import annotations

import asyncio
import getpass
import logging
import secrets as pysecrets
import sys
import time
from typing import Any

import httpx

from . import settings
from .decide import ModelVerdict, Request
from .policy import RuleResult
from .store import Store, VaultError

log = logging.getLogger("claude-vault.telegram")
API = "https://api.telegram.org"
TOKEN_NAME = "TELEGRAM_BOT_TOKEN"


class TelegramError(Exception):
    pass


async def _call(client: httpx.AsyncClient, token: str, method: str, **params: Any) -> Any:
    try:
        r = await client.post(f"{API}/bot{token}/{method}", json=params, timeout=params.get("timeout", 0) + 15)
    except httpx.HTTPError as e:
        # never include the URL (it contains the token) in errors
        raise TelegramError(f"{method}: network error {type(e).__name__}") from None
    data = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
    if not data.get("ok"):
        raise TelegramError(f"{method}: {data.get('description', r.status_code)}")
    return data["result"]


MAX_REVIEWABLE = 1500  # longer commands can't be shown whole on a phone, so they can't be approved there


def visible(text: str) -> str:
    """Show control and invisible format characters (bidi overrides, zero-width...) as \\u{...} so the text you
    approve is the text that runs."""
    import unicodedata
    return "".join(c if c in "\n\t" or unicodedata.category(c) not in ("Cc", "Cf") else f"\\u{{{ord(c):04x}}}"
                   for c in text)


def reviewable(req: Request) -> bool:
    return len(visible(req.command)) <= MAX_REVIEWABLE


def _fmt_request(req: Request, rule: RuleResult, model: ModelVerdict | None) -> str:
    from .execenv import describe_program
    cmd = visible(req.command)
    who = req.client.get("name") if isinstance(req.client, dict) else None
    lines = [
        "🔑 Claude wants to use: " + ", ".join(sorted(set(req.secrets))) + (f"  ({who})" if who else ""),
        "",
        "Command:",
        (cmd if len(cmd) <= MAX_REVIEWABLE else
         f"{cmd[:900]}\n…[{len(cmd) - 1400} chars hidden]…\n{cmd[-500:]}\n\n"
         f"🚫 Too long to review here ({len(cmd)} chars), so it can only be denied. "
         "Ask Claude to split it into smaller commands."),
        "",
        f"Program: {describe_program(req.program)}",
        f"Reason: {visible(req.reason[:300]) or '(none given)'}",
        f"Folder: {visible(req.cwd or '')}",
    ]
    if rule.danger:
        lines += ["", "⚠️ " + "; ".join(rule.reasons)]
    if model is not None:
        d = model.details or {}
        p = d.get("p_approve")
        lines.append("")
        lines.append(f"🧠 Model: {model.verdict}" + (f" (p_approve={p:.2f})" if isinstance(p, (int, float)) else "")
                     + ("" if model.trusted else " – not yet trained, advisory only"))
        if d.get("risk"):
            lines.append(f"   risk: {d['risk']}")
    return "\n".join(lines)


class TelegramBot:
    def __init__(self, token: str, chat_id: int, approval_timeout_s: float = 120) -> None:
        self._token = token
        self.chat_id = int(chat_id)
        self.timeout = approval_timeout_s
        self._client = httpx.AsyncClient()
        self._pending: dict[str, asyncio.Future[str]] = {}
        self._deny_only: set[str] = set()
        self._offset = 0

    @classmethod
    def from_store(cls, cfg: dict[str, Any] | None = None) -> "TelegramBot | None":
        cfg = cfg or settings.load()
        tg = cfg.get("telegram", {})
        token = Store.get_internal(TOKEN_NAME)
        if not token or not tg.get("chat_id"):
            return None
        return cls(token, tg["chat_id"], float(tg.get("approval_timeout_s", 120)))

    async def _api(self, method: str, **params: Any) -> Any:
        return await _call(self._client, self._token, method, **params)

    # ---- Notifier ------------------------------------------------------
    async def notify(self, text: str) -> None:
        await self._api("sendMessage", chat_id=self.chat_id, text=text[:4000], disable_web_page_preview=True)

    # ---- HumanApprover -------------------------------------------------
    async def ask(self, req: Request, rule: RuleResult, model: ModelVerdict | None,
                  external: "asyncio.Future[str] | None" = None) -> str:
        """`external`: a future another approver (the Keyring app) may resolve first; the
        first answer wins and this message is edited to say where it was answered."""
        rid = pysecrets.token_hex(8)
        fut: asyncio.Future[str] = asyncio.get_running_loop().create_future()
        self._pending[rid] = fut
        if not reviewable(req):
            self._deny_only.add(rid)
        row = [{"text": "⛔ Deny", "callback_data": f"d:{rid}"}]
        if reviewable(req):
            row.insert(0, {"text": "✅ Approve", "callback_data": f"a:{rid}"})
        keyboard = {"inline_keyboard": [row]}
        if not rule.danger and reviewable(req):
            keyboard["inline_keyboard"].append([{"text": "♾ Always allow this exact command", "callback_data": f"w:{rid}"}])
        text = _fmt_request(req, rule, model) + f"\n\n⏳ Auto-deny in {int(self.timeout)}s"
        try:
            msg = await self._api("sendMessage", chat_id=self.chat_id, text=text, reply_markup=keyboard,
                                  disable_web_page_preview=True)
        except TelegramError as e:
            log.warning("could not send approval request: %s", e)
            self._pending.pop(rid, None)
            return "timeout"
        via_app = False
        try:
            waiting = {fut} | ({external} if external is not None else set())
            done, _ = await asyncio.wait(waiting, timeout=self.timeout, return_when=asyncio.FIRST_COMPLETED)
            if fut in done:
                answer = fut.result()
            elif external is not None and external in done:
                answer, via_app = external.result(), True
            else:
                answer = "timeout"
        finally:
            self._pending.pop(rid, None)
            self._deny_only.discard(rid)
        label = {"approve": "✅ Approved", "always": "♾ Approved (always)", "deny": "⛔ Denied",
                 "timeout": "⌛ Timed out – denied"}[answer]
        if via_app and answer != "timeout":
            label += " (answered in the Keyring app)"
        try:
            await self._api("editMessageText", chat_id=self.chat_id, message_id=msg["message_id"],
                            text=_fmt_request(req, rule, model) + f"\n\n{label}")
        except TelegramError:
            pass
        return answer

    # ---- polling -------------------------------------------------------
    def _handle_update(self, upd: dict[str, Any]) -> tuple[str, str] | None:
        """Returns (callback_query_id, toast) to acknowledge, or None."""
        cq = upd.get("callback_query")
        if not cq:
            return None
        msg = cq.get("message") or {}
        if cq.get("from", {}).get("id") != self.chat_id or msg.get("chat", {}).get("id") != self.chat_id:
            log.warning("ignored button press from an unknown Telegram user")
            return (cq["id"], "Not authorised")
        action, _, rid = (cq.get("data") or "").partition(":")
        fut = self._pending.get(rid)
        if fut is None or fut.done():
            return (cq["id"], "This request already expired")
        answer = {"a": "approve", "d": "deny", "w": "always"}.get(action, "deny")
        if rid in self._deny_only and answer != "deny":
            answer = "deny"  # too long to have been reviewed on the phone
        fut.set_result(answer)
        return (cq["id"], "Done")

    async def poll_forever(self) -> None:
        backoff = 1
        while True:
            try:
                updates = await self._api("getUpdates", offset=self._offset, timeout=50,
                                          allowed_updates=["callback_query", "message"])
                backoff = 1
                for upd in updates:
                    self._offset = max(self._offset, upd["update_id"] + 1)
                    ack = self._handle_update(upd)
                    if ack:
                        try:
                            await self._api("answerCallbackQuery", callback_query_id=ack[0], text=ack[1])
                        except TelegramError:
                            pass
                    elif (upd.get("message") or {}).get("chat", {}).get("id") == self.chat_id:
                        if (upd["message"].get("text") or "").strip() == "/status":
                            await self.notify(f"🟢 claude-vault is running. {len(self._pending)} pending approval(s).")
            except asyncio.CancelledError:
                raise
            except Exception as e:
                log.warning("telegram poll error: %s", e)
                await asyncio.sleep(backoff)
                backoff = min(backoff * 2, 60)


# ---- setup CLI -------------------------------------------------------------

async def _setup(token: str) -> int:
    async with httpx.AsyncClient() as c:
        me = await _call(c, token, "getMe")
        print(f"Bot found: @{me['username']}")
        print(f"Now open Telegram, find @{me['username']} and send it any message (e.g. /start).")
        print("Waiting up to 3 minutes…")
        offset = 0
        deadline = time.monotonic() + 180
        while time.monotonic() < deadline:
            for upd in await _call(c, token, "getUpdates", offset=offset, timeout=20):
                offset = upd["update_id"] + 1
                m = upd.get("message") or {}
                chat = m.get("chat", {})
                if chat.get("type") == "private":
                    name = chat.get("username") or chat.get("first_name") or "you"
                    ans = input(f"Got a message from {name} (id {chat['id']}). Use this chat? [y/N] ").strip().lower()
                    if ans == "y":
                        await _call(c, token, "getUpdates", offset=offset, timeout=0)  # mark read
                        return int(chat["id"])
        raise TelegramError("no message received - run setup again")


def cmd_setup(a):
    if not sys.stdin.isatty():
        raise VaultError("run this in your own terminal: the bot token is entered at a hidden prompt")
    print("Create a bot with @BotFather in Telegram (/newbot) and paste its token below.")
    token = getpass.getpass("Bot token (hidden): ").strip()
    if not token:
        raise VaultError("empty token")
    try:
        chat_id = asyncio.run(_setup(token))
    except TelegramError as e:
        raise VaultError(str(e)) from None
    Store.set_internal(TOKEN_NAME, token)
    settings.update("telegram", chat_id=chat_id)
    asyncio.run(TelegramBot(token, chat_id).notify("✅ claude-vault is connected. You'll get alerts and approval requests here."))
    print("Saved. Restart the daemon to activate: systemctl --user restart claude-vault")


def cmd_test(a):
    bot = TelegramBot.from_store()
    if bot is None:
        raise VaultError("Telegram is not set up: claude-vault telegram setup")
    asyncio.run(bot.notify("🔔 claude-vault test message"))
    print("sent")


def register_cli(sub) -> None:
    t = sub.add_parser("telegram", help="Telegram alerts and approvals")
    ts = t.add_subparsers(dest="tcmd", required=True)
    s = ts.add_parser("setup", help="connect a bot (token entered at a hidden prompt)")
    s.set_defaults(fn=cmd_setup)
    s = ts.add_parser("test", help="send a test message")
    s.set_defaults(fn=cmd_test)
