from __future__ import annotations

from gi.repository import GLib, Gtk

from .util import Ctx, button, card, clear, esc, eyebrow, fmt_when, hbox, mk_label, note, vbox


class ModelPage(Gtk.ScrolledWindow):
    def __init__(self, ctx: Ctx) -> None:
        super().__init__(hscrollbar_policy=Gtk.PolicyType.NEVER)
        self.ctx = ctx
        self.body = vbox(18, margin=28)
        self.body.set_size_request(640, -1)
        self.body.set_halign(Gtk.Align.START)
        self.set_child(self.body)
        self._poll = 0
        self.refresh()

    def refresh(self) -> None:
        self.ctx.run(lambda: self.ctx.api.get("/model"), self.render)

    def render(self, m: dict) -> None:
        b = self.body
        clear(b)
        b.append(eyebrow("Laya, learns from your decisions"))
        b.append(mk_label("Decision model", "page-title"))
        if not m["available"]:
            n, _ = note("neutral", esc(m.get("hint", "Not available.")))
            b.append(n)
            return
        tr = m["training"]
        if tr.get("running"):
            n, _ = note("wait", "<b>Training…</b> this can take a minute.", markup=True)
            b.append(n)
            if not self._poll:
                self._poll = GLib.timeout_add_seconds(3, self._again)
        if m.get("error"):
            n, _ = note("bad", f"<b>Model failed to load.</b> {esc(str(m['error']))}", markup=True)
            b.append(n)
        if tr.get("error"):
            n, _ = note("bad", f"<b>Training failed.</b> {esc(tr['error'])}", markup=True)
            b.append(n)
        if not m.get("ready"):
            status, kind = "Still loading…", "neutral"
        elif m.get("trusted"):
            status, kind = f"Trained ({m.get('active')}). It may auto-approve routine requests.", "good"
        else:
            status, kind = "Not trained yet. Advisory only: it can flag risky requests but never approves.", "neutral"
        n, _ = note(kind, f"<b>Status:</b> {esc(status)}", markup=True)
        b.append(n)

        lab = m["labels"]
        stats = hbox(40)
        for t, v in (("Decisions to learn from", lab["total"]), ("Approved", lab["yes"]), ("Denied", lab["no"]), ("Needed to train", m["need"])):
            stats.append(vbox(4, eyebrow(t), mk_label(str(v), "stat-num")))
        b.append(card(stats))
        b.append(mk_label("It learns from what you approve or deny on Telegram, and from labels you set in Activity. "
                          "Training or switching to a trained version can make it approve on its own, so each needs a one-time "
                          "code from Telegram.", "muted", "small", wrap=True))
        can = lab["total"] >= m["need"] and not tr.get("running")
        tb = button("Train on my decisions", "primary-btn", on_click=self.train)
        tb.set_sensitive(can)
        tb.set_halign(Gtk.Align.START)
        b.append(tb)

        b.append(eyebrow("Versions"))
        vs = m.get("versions") or []
        lb = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE)
        lb.add_css_class("boxed-list")
        for v in vs:
            active = v["version"] == m.get("active")
            row = hbox(12)
            row.append(vbox(2, mk_label(v["version"], "mono"),
                            mk_label(f"{fmt_when(v.get('trained_at'))} · {v.get('n_rows')} decisions · "
                                     + ("auto-approves routine" if v.get("trusted") else "advisory"), "muted", "small")))
            row.get_first_child().set_hexpand(True)
            if active:
                row.append(mk_label("ACTIVE", "tag", "tag-allow"))
            else:
                row.append(button("Roll back to this", "quiet-btn", on_click=lambda ver=v["version"]: self.activate(ver)))
            for s in ("top", "bottom", "start", "end"):
                getattr(row, f"set_margin_{s}")(12)
            lb.append(Gtk.ListBoxRow(child=row, activatable=False))
        if vs:
            b.append(lb)
        else:
            b.append(mk_label("No trained versions yet.", "muted"))
        if m.get("active"):
            b.append(button("Switch to untrained (advisory only)", "quiet-btn", on_click=lambda: self.activate(None)))

    def _again(self):
        self._poll = 0
        self.refresh()
        return False

    def train(self) -> None:
        self.ctx.coded(lambda code: self.ctx.api.post("/model/train", {"code": code} if code else {}),
                       lambda _: (self.ctx.toast("Training started"), self.refresh()))

    def activate(self, version) -> None:
        def make(code):
            return self.ctx.api.post("/model/activate", {"version": version, **({"code": code} if code else {})})
        self.ctx.coded(make, lambda _: (self.ctx.toast("Model switched"), self.refresh()))
