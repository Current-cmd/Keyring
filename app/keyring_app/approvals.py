from __future__ import annotations

import time

from gi.repository import Pango, Adw, GLib, Gtk

from .util import Ctx, button, card, eyebrow, hbox, mk_label, note, tidy_path, vbox


def mmss(sec: float) -> str:
    sec = max(0, int(sec))
    return f"{sec // 60}:{sec % 60:02d}"


class Card(Gtk.Box):
    def __init__(self, ctx: Ctx, p: dict, refresh) -> None:
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=22)
        self.ctx, self.p, self.refresh = ctx, p, refresh
        self.deadline = time.monotonic() + p["seconds_left"]
        self.total = max(1.0, p["total_seconds"])
        self.set_halign(Gtk.Align.CENTER)
        self.set_size_request(640, -1)
        self.add_css_class("approval-card")

        self.eb = eyebrow("")
        self.bar = Gtk.ProgressBar()
        self.bar.add_css_class("countdown")
        keys = ", ".join(p["secrets"])
        head = vbox(8, self.eb, mk_label(f"Claude wants to use {keys}", "page-title", wrap=True), self.bar)
        self.append(head)

        cmd = mk_label(p["command"], wrap=True, selectable=True)
        cmd.set_wrap_mode(Pango.WrapMode.CHAR)  # CHAR
        blk = vbox(0, cmd)
        blk.add_css_class("cmd-block")
        self.append(vbox(8, eyebrow("The exact command"), blk,
                         mk_label("The key is added as an environment variable. Its value never appears here or in Claude's view.",
                                  "muted", "small", wrap=True)))

        grid = Gtk.Grid(column_spacing=24, row_spacing=10)
        grid.add_css_class("card-box")
        for m in ("top", "bottom", "start", "end"):
            getattr(grid, f"set_margin_{m}")(0)
        rows = [("Reason", f"“{p['reason']}”" if p["reason"] else "(none given)", False),
                ("Folder", tidy_path(p["cwd"]) or "(unknown)", True)]
        client = (p.get("client") or {}).get("name")
        if client:
            rows.append(("From", client, False))
        inner = card(grid)
        for i, (k, v, mono) in enumerate(rows):
            grid.attach(eyebrow(k), 0, i, 1, 1)
            grid.attach(mk_label(v, *(("mono",) if mono else ()), wrap=True, selectable=True), 1, i, 1, 1)
        self.append(inner)

        checks = vbox(8, eyebrow("Checks"))
        if p["danger"]:
            b, _ = note("bad", "<b>Rules:</b> " + GLib.markup_escape_text("; ".join(p["rule_reasons"])) +
                        "  “Always allow” is not available for risky commands.", markup=True)
        else:
            b, _ = note("good", "<b>Rules:</b> " + GLib.markup_escape_text("; ".join(p["rule_reasons"]) or "no leak patterns found."), markup=True)
        checks.append(b)
        m = p.get("model")
        if m:
            d = m.get("details") or {}
            pa = d.get("p_approve")
            txt = f"<b>Decision model:</b> {GLib.markup_escape_text(str(m.get('verdict')))}"
            if isinstance(pa, (int, float)):
                txt += f" (p = {pa:.2f})"
            if d.get("risk"):
                txt += f", looks like: {GLib.markup_escape_text(str(d['risk']))}"
            if not m.get("trusted"):
                txt += ". Not trained yet, so it can't approve on its own."
            nb, _ = note("neutral", txt, markup=True)
            checks.append(nb)
        self.append(checks)

        deny = button("Deny", "danger-btn", "big", on_click=lambda: self.answer("deny"))
        self.once = button("Approve once", "primary-btn", "big", on_click=lambda: self.answer("approve"))
        self.always = button("Always allow here", "outline-btn", "big", on_click=lambda: self.answer("always"))
        acts = hbox(12)
        if p["telegram"]:
            acts.append(self.once)
            if not p["danger"]:
                acts.append(self.always)
        sp = Gtk.Box(hexpand=True)
        acts.append(sp)
        acts.append(deny)
        self.append(acts)
        if p["telegram"]:
            self.append(mk_label("Approving is confirmed on Telegram: approve there, or choose Approve once / Always allow and enter the "
                                 "one-time code the vault sends you. Denying needs nothing.", "muted", "small", wrap=True))
        else:
            nb, _ = note("neutral", "<b>Approving needs Telegram.</b> This app can't approve requests by itself, because "
                         "anything running as you could press the button. Set it up with <tt>claude-vault telegram setup</tt>. "
                         "Until then this request will time out and be denied. You can deny it right now.", markup=True)
            self.append(nb)
        self.tick()

    def tick(self) -> None:
        left = self.deadline - time.monotonic()
        self.eb.set_text(f"WAITING FOR YOU · AUTO-DENY IN {mmss(left)}")
        self.bar.set_fraction(max(0.0, min(1.0, left / self.total)))

    def answer(self, a: str) -> None:
        pid = self.p["id"]

        def make(code):
            return self.ctx.api.post(f"/approvals/{pid}/answer", {"answer": a, **({"code": code} if code else {})})

        def ok(_):
            self.ctx.toast({"deny": "Denied", "approve": "Approved once", "always": "Approved and remembered"}[a])
            self.refresh()
        if a == "deny":
            self.ctx.run(lambda: make(None), ok)
        else:
            self.ctx.coded(make, ok)


class ApprovalsPage(Gtk.Stack):
    def __init__(self, ctx: Ctx, refresh) -> None:
        super().__init__()
        self.ctx, self.refresh = ctx, refresh
        self.cards: dict[str, Card] = {}
        self.empty = Adw.StatusPage(icon_name="emblem-ok-symbolic", title="Nothing waiting for you",
                                    description="When Claude asks to use a key that needs your approval, it shows up here and in a desktop notification.")
        self.box = vbox(32, margin=40)
        sc = Gtk.ScrolledWindow(hscrollbar_policy=Gtk.PolicyType.NEVER)
        sc.set_child(self.box)
        self.add_named(self.empty, "empty")
        self.add_named(sc, "list")
        self.set_visible_child_name("empty")
        GLib.timeout_add_seconds(1, self._tick)

    def _tick(self):
        for c in self.cards.values():
            c.tick()
        return True

    def update(self, pending: list[dict]) -> list[dict]:
        """Sync cards; returns the newly arrived requests."""
        ids = {p["id"] for p in pending}
        new = []
        for rid in list(self.cards):
            if rid not in ids:
                self.box.remove(self.cards.pop(rid))
        for p in pending:
            if p["id"] not in self.cards:
                card = Card(self.ctx, p, self.refresh)
                self.cards[p["id"]] = card
                self.box.append(card)
                new.append(p)
        self.set_visible_child_name("list" if self.cards else "empty")
        return new
