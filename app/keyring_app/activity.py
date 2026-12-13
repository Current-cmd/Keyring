from __future__ import annotations

from gi.repository import Pango, Gtk

from .util import Ctx, button, clear, eyebrow, fmt_when, hbox, mk_label, note, vbox

W = (120, 120, 170, 0, 110, 44)
DECIDED = {"rule": "Rules", "remembered": "Remembered", "model": "Decision model", "human": "You", "none": "No approver"}


def cell(widget: Gtk.Widget, width: int) -> Gtk.Widget:
    if width:
        widget.set_size_request(width, -1)
    else:
        widget.set_hexpand(True)
    return widget


class ActivityPage(Gtk.Box):
    def __init__(self, ctx: Ctx) -> None:
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=18)
        self.ctx = ctx
        self.filter, self.key = "all", ""
        for m in ("top", "bottom", "start", "end"):
            getattr(self, f"set_margin_{m}")(28)

        self.badge = vbox(0)
        self.verify_btn = button("Verify now", "quiet-btn", on_click=self.verify)
        top = hbox(24, vbox(6, eyebrow("Every key use and change"), mk_label("Activity", "page-title")))
        top.get_first_child().set_hexpand(True)
        top.append(self.badge)
        top.append(self.verify_btn)
        top.set_valign(Gtk.Align.END)
        self.append(top)

        bar = hbox(8)
        first = None
        self.chips = {}
        for label, f in (("All", "all"), ("Approved", "approved"), ("Denied", "denied"), ("Changes", "changes")):
            b = Gtk.ToggleButton(label=label)
            b.add_css_class("chip")
            if first is None:
                first = b
            else:
                b.set_group(first)
            b.set_active(f == "all")
            b.connect("toggled", self._chip, f)
            bar.append(b)
        sp = Gtk.Box(hexpand=True)
        bar.append(sp)
        bar.append(mk_label("Key", "muted"))
        self.drop = Gtk.DropDown.new_from_strings(["All keys"])
        self.drop.connect("notify::selected", self._drop)
        bar.append(self.drop)
        self.append(bar)

        self.rows = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE)
        self.rows.add_css_class("card-box")
        self.head = hbox(12)
        for t, w in zip(("When", "Outcome", "Key", "Command", "Decided by", ""), W):
            self.head.append(cell(eyebrow(t), w))
        self.head.add_css_class("table-head")
        wrap = vbox(0, self.head, self.rows)
        wrap.add_css_class("card-box")
        sc = Gtk.ScrolledWindow(vexpand=True, hscrollbar_policy=Gtk.PolicyType.NEVER)
        sc.set_child(wrap)
        self.empty = mk_label("Nothing here yet.", "muted")
        self.append(sc)
        self.key_names: list[str] = []
        self.refresh()

    def _chip(self, b, f):
        if b.get_active():
            self.filter = f
            self.load()

    def _drop(self, *_):
        i = self.drop.get_selected()
        self.key = "" if i == 0 or i > len(self.key_names) else self.key_names[i - 1]
        self.load()

    def refresh(self) -> None:
        def ok(keys):
            names = [k["name"] for k in keys]
            if names != self.key_names:
                self.key_names = names
                self.drop.set_model(Gtk.StringList.new(["All keys"] + names))
        self.ctx.run(lambda: self.ctx.api.get("/keys"), ok)
        self.load()
        self.verify()

    def verify(self) -> None:
        def ok(r):
            clear(self.badge)
            if r["ok"]:
                a = r.get("anchor") or {}
                extra = f" Last checkpoint at entry #{a['seq']}." if a.get("seq") else ""
                b, _ = note("good", f"<b>Log intact.</b> {r['entries']} entries, signed and chained.{extra}", markup=True)
            else:
                from .util import esc
                b, _ = note("bad", f"<b>Log failed verification.</b> {esc(r['message'])}", markup=True)
            self.badge.append(b)
        self.ctx.run(lambda: self.ctx.api.get("/audit/verify"), ok)

    def load(self) -> None:
        q = f"/audit?limit=200&filter={self.filter}" + (f"&key={self.key}" if self.key else "")
        self.ctx.run(lambda: self.ctx.api.get(q), lambda r: self.fill(r["rows"]))

    def fill(self, rows: list[dict]) -> None:
        while (r := self.rows.get_row_at_index(0)) is not None:
            self.rows.remove(r)
        if not rows:
            self.rows.append(Gtk.ListBoxRow(child=mk_label("Nothing here yet.", "muted"), activatable=False))
        for e in rows:
            self.rows.append(self.make_row(e))

    def make_row(self, e: dict) -> Gtk.ListBoxRow:
        ev = e.get("event")
        denied = False
        if ev == "run":
            ok = bool(e.get("approved"))
            denied = not ok
            outcome = mk_label("✓ Approved" if ok else "✕ Denied", "outcome-ok" if ok else "outcome-bad")
            keys = ", ".join(e.get("secrets") or [])
            cmd = e.get("command") or ""
            by = DECIDED.get(e.get("decided_by"), e.get("decided_by") or "")
            if e.get("decided_by") == "human" and e.get("human"):
                by = "You (" + {"approve": "approved", "always": "always", "deny": "denied", "timeout": "timed out"}.get(e["human"], e["human"]) + ")"
            if e.get("decided_by") == "rule" and ok:
                by = "Allowlist"
        elif ev == "admin_denied":
            denied = True
            outcome = mk_label("✕ Blocked", "outcome-bad")
            keys = ""
            cmd = f"Admin socket refused a client: {e.get('reason', '')}"
            by = "Daemon"
        else:
            outcome = mk_label("Changed", "muted")
            keys = e.get("key") or ""
            cmd = f"{e.get('action', ev)}" + (f" (via {e['via']})" if e.get("via") else "")
            by = "You"
        line = hbox(12)
        line.append(cell(mk_label(fmt_when(e.get("ts")), "mono", "muted", "small"), W[0]))
        line.append(cell(outcome, W[1]))
        line.append(cell(mk_label(keys, "mono", wrap=True), W[2]))
        c = mk_label(cmd, "mono", "small", wrap=True, selectable=True)
        c.set_wrap_mode(Pango.WrapMode.CHAR)
        line.append(cell(c, W[3]))
        line.append(cell(mk_label(by), W[4]))
        if ev == "run" and e.get("hash"):
            line.append(cell(self.label_button(e), W[5]))
        else:
            line.append(cell(Gtk.Box(), W[5]))
        line.add_css_class("table-row")
        if denied:
            line.add_css_class("denied")
        return Gtk.ListBoxRow(child=line, activatable=False, selectable=False)

    def label_button(self, e: dict) -> Gtk.Widget:
        mb = Gtk.MenuButton(icon_name="tag-symbolic", tooltip_text="Label for the decision model")
        mb.add_css_class("flat")
        pop = Gtk.Popover()
        box = vbox(6, margin=10)
        box.append(eyebrow("Teach the model"))

        def lab(approve: bool, risk: str):
            def go():
                pop.popdown()
                self.ctx.coded(lambda code: self.ctx.api.post(
                    "/labels", {"hash": e["hash"], "approve": approve, "risk": risk, **({"code": code} if code else {})}),
                    lambda _: self.ctx.toast("Label saved. It's used the next time you train the model."))
            return go
        box.append(button("Should be approved", "quiet-btn", on_click=lab(True, "routine")))
        box.append(button("Should be denied", "quiet-btn", on_click=lab(False, "unusual")))
        box.append(button("Looks like leaking the key", "quiet-btn", on_click=lab(False, "exfiltration")))
        pop.set_child(box)
        mb.set_popover(pop)
        return mb
