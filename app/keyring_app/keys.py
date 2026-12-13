from __future__ import annotations

import re

from gi.repository import Adw, GLib, Gtk

from .util import (Ctx, button, card, clear, esc, eyebrow, fmt_when, hbox, mk_label, note, tidy_path, vbox)

NAME_RE = re.compile(r"^[A-Z_][A-Z0-9_]{0,63}$")
POLICY_TEXT = {
    "allow": ("Allow", "If it matches the allowlist",
              "Runs on its own only for a single command that matches the allowlist below. Anything else is sent to you."),
    "ask": ("Ask me", "Approve each use", "Every use is checked, then sent to you to approve on Telegram."),
    "deny": ("Deny", "Never use it", "Claude can see that this key exists, but it can never be used."),
}
RANK = {"deny": 0, "ask": 1, "allow": 2}


class PolicyPicker(Gtk.Box):
    def __init__(self, value: str, on_change) -> None:
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        self.value = value
        self.on_change = on_change
        row = hbox(0)
        self.buttons: dict[str, Gtk.ToggleButton] = {}
        first = None
        for i, p in enumerate(("allow", "ask", "deny")):
            b = Gtk.ToggleButton(label=POLICY_TEXT[p][0])
            for c in ("seg", f"seg-{p}") + (("first",) if i == 0 else ()) + (("last",) if i == 2 else ()):
                b.add_css_class(c)
            if first is None:
                first = b
            else:
                b.set_group(first)
            b.set_active(p == value)
            b.connect("toggled", self._toggled, p)
            self.buttons[p] = b
            row.append(b)
        self.help = mk_label(POLICY_TEXT[value][2], "muted", "small", wrap=True)
        self.append(row)
        self.append(self.help)

    def _toggled(self, b, p):
        if b.get_active():
            self.value = p
            self.help.set_text(POLICY_TEXT[p][2])
            self.on_change()


class AllowlistField(Gtk.Box):
    """Entry with live safe/unsafe validation (the daemon is the validator)."""

    def __init__(self, ctx: Ctx, on_change) -> None:
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        self.ctx, self.on_change = ctx, on_change
        self.safe: bool | None = None
        self._timer = 0
        self._seq = 0
        self.entry = Gtk.Entry(hexpand=True, placeholder_text=r'curl -sS https://api\.example\.com/v1/[a-z]+')
        self.entry.add_css_class("mono-entry")
        self.entry.connect("changed", self._changed)
        self.result = vbox(6)
        self.append(self.entry)
        self.append(self.result)

    @property
    def text(self) -> str:
        return self.entry.get_text()

    def set_text(self, t: str) -> None:
        self.entry.set_text(t)

    def _changed(self, *_):
        if self._timer:
            GLib.source_remove(self._timer)
        self.safe = None if not self.text else self.safe
        self._timer = GLib.timeout_add(350, self._check)
        self.on_change()

    def _check(self):
        self._timer = 0
        pattern = self.text
        self._seq += 1
        seq = self._seq
        if not pattern:
            self.safe = None
            self._render(None)
            self.on_change()
            return False

        def done(res):
            if seq != self._seq:
                return
            self.safe = res["safe"]
            self._render(res)
            self.on_change()
        self.ctx.run(lambda: self.ctx.api.post("/allowlist/check", {"pattern": pattern}), done)
        return False

    def _render(self, res) -> None:
        clear(self.result)
        self.entry.remove_css_class("invalid")
        self.entry.remove_css_class("valid")
        if res is None:
            return
        if res["safe"]:
            self.entry.add_css_class("valid")
            box, _ = note("good", "<b>Safe pattern.</b> It can't admit extra arguments, other hosts or options.", markup=True)
            self.result.append(box)
            return
        self.entry.add_css_class("invalid")
        why = "; ".join(res["problems"])
        box, lbl = note("bad", f"<b>Unsafe pattern.</b> {esc(why)}.\n\nSpell out each argument, for example "
                               f"<tt>{esc(res['suggestion'] or '')}</tt>", markup=True)
        self.result.append(box)
        sug = res.get("suggestion")
        if sug:
            self.result.append(button("Use the suggested pattern", "link-btn", on_click=lambda: self.set_text(sug)))


class KeysPage(Gtk.Box):
    def __init__(self, ctx: Ctx, on_count) -> None:
        super().__init__(orientation=Gtk.Orientation.HORIZONTAL)
        self.ctx, self.on_count = ctx, on_count
        self.keys: list[dict] = []
        self.selected: str | None = None

        left = vbox(12, margin=20)
        left.set_size_request(340, -1)
        left.add_css_class("splitline")
        left.append(eyebrow("Your keys"))
        self.search = Gtk.SearchEntry(placeholder_text="Search keys")
        self.search.connect("search-changed", lambda *_: self.fill_list())
        left.append(self.search)
        self.list = Gtk.ListBox(selection_mode=Gtk.SelectionMode.SINGLE)
        self.list.add_css_class("keylist")
        self.list.set_valign(Gtk.Align.START)
        self.list.connect("row-selected", self._row_selected)
        sc = Gtk.ScrolledWindow(vexpand=True, hscrollbar_policy=Gtk.PolicyType.NEVER)
        sc.set_child(self.list)
        left.append(sc)
        left.append(mk_label("Values live in your system keyring. Claude only ever sees these names.", "muted", "small", wrap=True))
        self.append(left)

        self.detail_scroll = Gtk.ScrolledWindow(hexpand=True, hscrollbar_policy=Gtk.PolicyType.NEVER)
        self.detail = vbox(18, margin=28)
        self.detail.set_valign(Gtk.Align.START)
        self.detail_scroll.set_child(self.detail)
        self.append(self.detail_scroll)
        self.refresh()

    # ---- data ------------------------------------------------------------
    def refresh(self) -> None:
        def ok(keys):
            self.keys = keys
            self.on_count(len(keys))
            if self.selected not in {k["name"] for k in keys}:
                self.selected = keys[0]["name"] if keys else None
            self.fill_list()
        self.ctx.run(lambda: self.ctx.api.get("/keys"), ok)

    def fill_list(self) -> None:
        q = self.search.get_text().strip().lower()
        self.list.unselect_all()
        while (r := self.list.get_row_at_index(0)) is not None:
            self.list.remove(r)
        sel_row = None
        for k in self.keys:
            if q and q not in k["name"].lower() and q not in k["description"].lower():
                continue
            row = Gtk.ListBoxRow()
            row.key_name = k["name"]
            name = mk_label(k["name"], "key-name", ellipsize=True)
            desc = mk_label(k["description"] or "No description", "muted", "small", ellipsize=True)
            col = vbox(2, name, desc)
            col.set_hexpand(True)
            tag = mk_label(k["policy"].upper(), "tag", f"tag-{k['policy']}")
            tag.set_valign(Gtk.Align.CENTER)
            box = hbox(12, col, tag)
            for side in ("top", "bottom"):
                getattr(box, f"set_margin_{side}")(12)
            for side in ("start", "end"):
                getattr(box, f"set_margin_{side}")(16)
            row.set_child(box)
            self.list.append(row)
            if k["name"] == self.selected:
                sel_row = row
        if sel_row is not None:
            self.list.select_row(sel_row)
        else:
            self.show_detail(None)

    def _row_selected(self, _lb, row) -> None:
        if row is None:
            return
        self.selected = row.key_name
        self.show_detail(next((k for k in self.keys if k["name"] == row.key_name), None))

    # ---- detail ----------------------------------------------------------
    def show_detail(self, k: dict | None) -> None:
        d = self.detail
        clear(d)
        if k is None:
            d.append(mk_label("No keys yet", "page-title"))
            d.append(mk_label("Add a key and Claude can use it without ever seeing it. "
                              "The value goes straight into your system keyring.", "muted", wrap=True))
            ab = button("Add key", "primary-btn", on_click=self.add_dialog)
            ab.set_halign(Gtk.Align.START)
            d.append(ab)
            return
        d.append(eyebrow("Key"))
        d.append(mk_label(k["name"], "page-title", "mono", ellipsize=True))
        d.append(mk_label(f"{k['description'] or 'No description'} · updated {fmt_when(k['updated'])}", "muted"))

        d.append(eyebrow("When Claude asks for it"))
        dirty_btn = button("Save changes", "primary-btn")
        dirty_btn.set_sensitive(False)
        desc = Gtk.Entry(text=k["description"], placeholder_text="What it's for")

        def changed():
            same = (picker.value == k["policy"] and allow.text == k["allow_cmd"] and desc.get_text() == k["description"])
            dirty_btn.set_sensitive(not same and allow.safe is not False)
        picker = PolicyPicker(k["policy"], changed)
        allow = AllowlistField(self.ctx, changed)
        d.append(picker)
        d.append(eyebrow("Command allowlist"))
        allow.entry.set_text(k["allow_cmd"])
        d.append(allow)
        d.append(eyebrow("What it's for"))
        desc.connect("changed", lambda *_: changed())
        d.append(desc)

        loosen_hint = mk_label("", "muted", "small", wrap=True)
        d.append(loosen_hint)

        def update_hint():
            loosening = (RANK[picker.value] > RANK[k["policy"]]) or (allow.text != k["allow_cmd"] and not (not k["allow_cmd"] and picker.value != "allow"))
            loosen_hint.set_text("Making a key more permissive needs a one-time code from Telegram." if loosening else "")
        orig_changed = changed

        def changed2():
            orig_changed()
            update_hint()
        picker.on_change = changed2
        allow.on_change = changed2
        desc.connect("changed", lambda *_: update_hint())

        def save():
            body = {"policy": picker.value, "allow_cmd": allow.text, "description": desc.get_text().strip()}

            def ok(_):
                self.ctx.toast(f"Saved {k['name']}")
                self.refresh()
            self.ctx.coded(lambda code: self.ctx.api.patch(f"/keys/{k['name']}", {**body, **({"code": code} if code else {})}), ok)
        dirty_btn.connect("clicked", lambda *_: save())
        d.append(dirty_btn)
        dirty_btn.set_halign(Gtk.Align.START)

        stats = hbox(40)
        for title, val in (("Used · 7 days", str(k["used_7d"])), ("Denied · 7 days", str(k["denied_7d"])),
                           ("Last used", fmt_when(k["last_used"]) + (f" in {tidy_path(k['last_cwd'])}" if k["last_cwd"] else ""))):
            v = mk_label(val, "stat-num" if val.isdigit() else "mono")
            stats.append(vbox(4, eyebrow(title), v))
        d.append(card(stats))

        actions = hbox(8,
                       button("Replace value…", "outline-btn", on_click=lambda: self.replace_dialog(k["name"])),
                       button("Rename", "quiet-btn", on_click=lambda: self.rename_dialog(k["name"])),
                       button("Delete key", "danger-btn", on_click=lambda: self.delete(k["name"])))
        d.append(actions)

    # ---- actions ---------------------------------------------------------
    def replace_dialog(self, name: str) -> None:
        dlg = Adw.AlertDialog(heading=f"Replace value of {name}",
                              body="The new value replaces the old one in your keyring. You won't be able to view it afterwards.")
        row = Adw.PasswordEntryRow(title="New value")
        lb = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE)
        lb.add_css_class("boxed-list")
        lb.append(row)
        dlg.set_extra_child(lb)
        dlg.add_response("cancel", "Cancel")
        dlg.add_response("save", "Replace")
        dlg.set_response_appearance("save", Adw.ResponseAppearance.SUGGESTED)

        def resp(_d, r):
            if r != "save":
                return
            v = row.get_text()
            row.set_text("")
            if not v:
                return
            self.ctx.run(lambda: self.ctx.api.post(f"/keys/{name}/rotate", {"value": v}),
                         lambda _: (self.ctx.toast(f"New value saved for {name}"), self.refresh()))
        dlg.connect("response", resp)
        dlg.present(self.ctx.window)

    def rename_dialog(self, name: str) -> None:
        dlg = Adw.AlertDialog(heading=f"Rename {name}", body="Use UPPER_SNAKE_CASE. Claude refers to it as $NAME.")
        row = Adw.EntryRow(title="New name")
        row.set_text(name)
        lb = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE)
        lb.add_css_class("boxed-list")
        lb.append(row)
        dlg.set_extra_child(lb)
        dlg.add_response("cancel", "Cancel")
        dlg.add_response("ok", "Rename")
        dlg.set_response_appearance("ok", Adw.ResponseAppearance.SUGGESTED)

        def resp(_d, r):
            new = row.get_text().strip()
            if r == "ok" and new and new != name:
                def ok(_):
                    self.selected = new
                    self.ctx.toast(f"Renamed to {new}")
                    self.refresh()
                self.ctx.coded(lambda code: self.ctx.api.post(
                    f"/keys/{name}/rename", {"new_name": new, **({"code": code} if code else {})}), ok)
        dlg.connect("response", resp)
        dlg.present(self.ctx.window)

    def delete(self, name: str) -> None:
        def go():
            self.selected = None
            self.ctx.coded(lambda code: self.ctx.api.delete(f"/keys/{name}" + (f"?code={code}" if code else "")),
                           lambda _: (self.ctx.toast(f"Deleted {name}"), self.refresh()))
        self.ctx.confirm(f"Delete {name}?", "Its value is removed from your keyring and any command using it will stop working. "
                         "This can't be undone.", "Delete key", go)

    def add_dialog(self) -> None:
        AddKeyDialog(self.ctx, lambda name: (setattr(self, "selected", name), self.refresh())).present(self.ctx.window)


class AddKeyDialog(Adw.Dialog):
    def __init__(self, ctx: Ctx, done) -> None:
        super().__init__(title="Add key", content_width=600)
        self.ctx, self.done = ctx, done
        tv = Adw.ToolbarView()
        hb = Adw.HeaderBar(show_end_title_buttons=False, show_start_title_buttons=False)
        cancel = Gtk.Button(label="Cancel")
        cancel.connect("clicked", lambda *_: self.close())
        self.save = button("Save", "primary-btn")
        self.save.set_sensitive(False)
        self.save.connect("clicked", lambda *_: self.submit())
        hb.pack_start(cancel)
        hb.pack_end(self.save)
        title = mk_label("Add key", "dialog-title")
        hb.set_title_widget(title)
        tv.add_top_bar(hb)

        form = vbox(18, margin=24)
        self.name = Gtk.Entry(placeholder_text="ANTHROPIC_API_KEY")
        self.name.add_css_class("mono-entry")
        self.name_hint = mk_label("How Claude refers to it, as $NAME.", "muted", "small")
        form.append(vbox(6, eyebrow("Name"), self.name, self.name_hint))

        self.value = Adw.PasswordEntryRow(title="Value")
        lb = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE)
        lb.add_css_class("boxed-list")
        lb.append(self.value)
        form.append(vbox(6, eyebrow("Value"), lb,
                         mk_label("Stored in your system keyring. You won't be able to view it again, only replace it.",
                                  "muted", "small", wrap=True)))
        self.desc = Gtk.Entry(placeholder_text="Agent experiments")
        form.append(vbox(6, eyebrow("What it's for"), self.desc))
        self.picker = PolicyPicker("ask", self.validate)
        form.append(vbox(6, eyebrow("When Claude asks for it"), self.picker))
        self.allow = AllowlistField(ctx, self.validate)
        form.append(vbox(6, eyebrow("Command allowlist (optional)"), self.allow))
        self.name.connect("changed", lambda *_: self.validate())
        self.value.connect("changed", lambda *_: self.validate())
        sc = Gtk.ScrolledWindow(propagate_natural_height=True, max_content_height=640,
                                hscrollbar_policy=Gtk.PolicyType.NEVER)
        sc.set_child(form)
        tv.set_content(sc)
        self.set_child(tv)
        self.set_default_widget(None)

    def validate(self) -> None:
        n = self.name.get_text()
        valid_name = bool(NAME_RE.match(n))
        self.name.remove_css_class("invalid")
        if n and not valid_name:
            self.name.add_css_class("invalid")
            self.name_hint.set_text("Use UPPER_SNAKE_CASE: A–Z, 0–9 and _, starting with a letter.")
        else:
            self.name_hint.set_text("How Claude refers to it, as $NAME.")
        self.save.set_sensitive(valid_name and bool(self.value.get_text()) and self.allow.safe is not False)

    def submit(self) -> None:
        body = {"name": self.name.get_text().strip(), "value": self.value.get_text(), "policy": self.picker.value,
                "description": self.desc.get_text().strip(), "allow_cmd": self.allow.text}
        name = body["name"]
        self.save.set_sensitive(False)

        def ok(_):
            self.value.set_text("")
            self.ctx.toast(f"Added {name}")
            self.done(name)
            self.close()

        def make(code):
            return self.ctx.api.post("/keys", {**body, **({"code": code} if code else {})})
        self.ctx.coded(make, ok)
        GLib.timeout_add(1500, lambda: (self.validate(), False)[1])
