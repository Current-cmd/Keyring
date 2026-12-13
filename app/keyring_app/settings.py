from __future__ import annotations

from gi.repository import Pango, Adw, Gtk

from .util import Ctx, button, clear, eyebrow, hbox, mk_label, note, tidy_path, vbox


class SettingsPage(Gtk.ScrolledWindow):
    def __init__(self, ctx: Ctx) -> None:
        super().__init__(hscrollbar_policy=Gtk.PolicyType.NEVER)
        self.ctx = ctx
        self.body = vbox(22, margin=28)
        self.body.set_size_request(640, -1)
        self.body.set_halign(Gtk.Align.START)
        self.set_child(self.body)
        self.refresh()

    def refresh(self) -> None:
        def ok(s):
            self.ctx.run(lambda: self.ctx.api.get("/remembered"), lambda r: self.render(s, r))
        self.ctx.run(lambda: self.ctx.api.get("/settings"), ok)

    def render(self, s: dict, remembered: list[dict]) -> None:
        b = self.body
        clear(b)
        b.append(eyebrow("Alerts, approvals and memory"))
        b.append(mk_label("Settings", "page-title"))

        # Telegram
        b.append(eyebrow("Telegram"))
        tg = s["telegram"]["configured"]
        n, _ = note("good" if tg else "neutral",
                    "<b>Connected.</b> Alerts and approval requests go to your Telegram chat. It is also where one-time "
                    "codes for approvals and for loosening changes are sent." if tg else
                    "<b>Not set up.</b> Without Telegram this app can only deny requests and make changes that tighten security. "
                    "Run <tt>claude-vault telegram setup</tt> in your own terminal, then restart the vault.", markup=True)
        b.append(n)
        t = button("Send test message", "quiet-btn", on_click=lambda: self.ctx.run(
            lambda: self.ctx.api.post("/settings/telegram-test"), lambda _: self.ctx.toast("Test message sent")))
        t.set_sensitive(tg)
        t.set_halign(Gtk.Align.START)
        b.append(t)

        # timeout
        b.append(eyebrow("Approval timeout"))
        spin = Gtk.SpinButton.new_with_range(15, 900, 15)
        spin.set_value(s["approval_timeout_s"])
        save = button("Apply", "quiet-btn", on_click=lambda: self.ctx.run(
            lambda: self.ctx.api.post("/settings/timeout", {"seconds": int(spin.get_value())}),
            lambda r: self.ctx.toast(f"Requests auto-deny after {r['approval_timeout_s']}s")))
        b.append(hbox(10, spin, mk_label("seconds before an unanswered request is denied"), save))

        # remembered
        b.append(eyebrow("Remembered “always allow”"))
        if not remembered:
            b.append(mk_label("Nothing remembered. Commands you choose to always allow appear here.", "muted"))
        else:
            lb = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE)
            lb.add_css_class("boxed-list")
            for r in remembered:
                cmd = mk_label(r["command"], "mono", "small", wrap=True)
                cmd.set_wrap_mode(Pango.WrapMode.CHAR)
                col = vbox(2, cmd, mk_label(f"{', '.join(r['secrets'])} · {tidy_path(r['cwd']) or 'any folder'}", "muted", "small"))
                col.set_hexpand(True)
                row = hbox(12, col, button("Remove", "quiet-btn", on_click=lambda fp=r["id"]: self.forget(fp)))
                for side in ("top", "bottom", "start", "end"):
                    getattr(row, f"set_margin_{side}")(12)
                lb.append(Gtk.ListBoxRow(child=row, activatable=False))
            b.append(lb)

        n, _ = note("neutral", "<b>About this app.</b> Keyring is a convenience window onto the vault. Anything running as you "
                    "could drive it, so it can never approve a request or loosen a key by itself: those need a code from "
                    "Telegram. Denying, tightening, renaming and removing are always allowed.", markup=True)
        b.append(n)

    def forget(self, fp: str) -> None:
        self.ctx.run(lambda: self.ctx.api.delete(f"/remembered/{fp}"), lambda _: (self.ctx.toast("Removed"), self.refresh()))
