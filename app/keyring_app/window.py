from __future__ import annotations

import subprocess

from gi.repository import Adw, GLib, Gtk

from .activity import ActivityPage
from .approvals import ApprovalsPage
from .keys import KeysPage
from .model import ModelPage
from .settings import SettingsPage
from .util import Ctx, button, hbox, mk_label, vbox

SECTIONS = [("keys", "Keys", "dialog-password-symbolic"),
            ("approvals", "Approvals", "security-high-symbolic"),
            ("activity", "Activity", "view-list-symbolic"),
            ("model", "Decision model", "applications-science-symbolic"),
            ("settings", "Settings", "preferences-system-symbolic")]


class KeyringWindow(Adw.ApplicationWindow):
    def __init__(self, app, on_new_approval, on_approvals_gone) -> None:
        super().__init__(application=app, title="Keyring", default_width=1220, default_height=780)
        self.set_hide_on_close(True)
        self.on_new_approval, self.on_approvals_gone = on_new_approval, on_approvals_gone
        self.toasts = Adw.ToastOverlay()
        self.set_content(self.toasts)
        self.ctx = Ctx(self, self.toasts, self.show_offline)
        self.online = False
        self.built = False
        self.pages: dict[str, Gtk.Widget] = {}

        self.root = Gtk.Stack()
        self.toasts.set_child(self.root)
        self.root.add_named(self._loading(), "loading")
        self.root.add_named(self._offline(), "offline")
        self.root.set_visible_child_name("loading")
        self.poll_now()
        GLib.timeout_add_seconds(2, self._poll)

    # ---- offline -----------------------------------------------------------
    def _loading(self) -> Gtk.Widget:
        return Adw.StatusPage(title="Connecting…", child=Gtk.Spinner(spinning=True, width_request=32, height_request=32))

    def _offline(self) -> Gtk.Widget:
        page = Adw.StatusPage(icon_name="system-lock-screen-symbolic", title="Vault not running",
                              description="Keyring needs the claude-vault service. Start it and your keys appear here.")
        self.start_btn = button("Start vault", "primary-btn", on_click=self.start_vault)
        self.start_btn.set_halign(Gtk.Align.CENTER)
        page.set_child(vbox(8, self.start_btn))
        return page

    def show_offline(self) -> None:
        self.online = False
        self.root.set_visible_child_name("offline")

    def start_vault(self) -> None:
        self.start_btn.set_sensitive(False)

        def work():
            try:
                r = subprocess.run(["systemctl", "--user", "start", "claude-vault"], capture_output=True, text=True, timeout=30)
                return r.returncode == 0, (r.stderr or "").strip()[:200]
            except Exception as e:  # noqa: BLE001
                return False, type(e).__name__

        def done(res):
            self.start_btn.set_sensitive(True)
            if not res[0]:
                self.ctx.toast("Could not start the vault: " + res[1])
            else:
                GLib.timeout_add(1200, lambda: (self.poll_now(), False)[1])
        self.ctx.run(work, done)

    # ---- polling -------------------------------------------------------------
    def _poll(self):
        self.poll_now()
        return True

    def poll_now(self) -> None:
        def work():
            return self.ctx.api.get("/approvals", timeout=4)["pending"]
        self.ctx.run(work, self._polled)

    def _polled(self, pending: list[dict]) -> None:
        if not self.online:
            self.online = True
            if not self.built:
                self.build()
            else:
                self.pages["keys"].refresh()
            self.root.set_visible_child_name("main")
        new = self.pages["approvals"].update(pending)
        n = len(pending)
        self.badge.set_text(str(n))
        self.badge.set_visible(n > 0)
        for p in new:
            self.on_new_approval(p)
        self.on_approvals_gone({p["id"] for p in pending})

    # ---- main layout ---------------------------------------------------------------
    def build(self) -> None:
        self.built = True
        split = Adw.NavigationSplitView(min_sidebar_width=210, max_sidebar_width=250, sidebar_width_fraction=0.2)
        self.root.add_named(split, "main")

        # sidebar
        self.nav = Gtk.ListBox(selection_mode=Gtk.SelectionMode.SINGLE)
        self.nav.add_css_class("nav-list")
        self.key_count = mk_label("", "count-plain")
        self.badge = mk_label("0", "count-badge", xalign=0.5)
        self.badge.set_visible(False)
        for sid, title, icon in SECTIONS:
            row = Gtk.ListBoxRow()
            row.section = sid
            line = hbox(10, Gtk.Image.new_from_icon_name(icon), mk_label(title))
            line.add_css_class("nav-row")
            line.append(Gtk.Box(hexpand=True))
            if sid == "keys":
                line.append(self.key_count)
            if sid == "approvals":
                line.append(self.badge)
            row.set_child(line)
            self.nav.append(row)
        self.status_dot = Gtk.Box(valign=Gtk.Align.CENTER)
        self.status_dot.add_css_class("dot")
        self.status_dot.add_css_class("dot-on")
        status = hbox(8, self.status_dot, mk_label("VAULT RUNNING", "status-label", "status-on"))
        bands = vbox(6)
        for w, cls in ((1.0, "band-1"), (0.82, "band-2"), (0.64, "band-3")):
            band = Gtk.Box(hexpand=True, halign=Gtk.Align.END)
            band.set_size_request(int(176 * w), 8)
            band.add_css_class("band")
            band.add_css_class(cls)
            bands.append(band)
        side = vbox(12, self.nav, Gtk.Box(vexpand=True), status, bands, margin=12)
        side.add_css_class("sidebar-pane")
        tv = Adw.ToolbarView()
        hb = Adw.HeaderBar()
        hb.set_title_widget(hbox(8, Gtk.Image.new_from_icon_name("dialog-password-symbolic"), mk_label("Keyring", "app-title")))
        tv.add_top_bar(hb)
        tv.set_content(side)
        split.set_sidebar(Adw.NavigationPage(title="Keyring", child=tv))

        # content
        self.stack = Gtk.Stack(transition_type=Gtk.StackTransitionType.CROSSFADE)
        self.pages["keys"] = KeysPage(self.ctx, lambda n: self.key_count.set_text(str(n)))
        self.pages["approvals"] = ApprovalsPage(self.ctx, self.poll_now)
        self.pages["activity"] = ActivityPage(self.ctx)
        self.pages["model"] = ModelPage(self.ctx)
        self.pages["settings"] = SettingsPage(self.ctx)
        for sid, _, _ in SECTIONS:
            self.stack.add_named(self.pages[sid], sid)
        ctv = Adw.ToolbarView()
        self.content_title = mk_label("Keys", "app-title")
        chb = Adw.HeaderBar()
        chb.set_title_widget(self.content_title)
        self.add_btn = button("Add key", "danger-btn", on_click=self.pages["keys"].add_dialog)
        chb.pack_end(self.add_btn)
        ctv.add_top_bar(chb)
        ctv.set_content(self.stack)
        split.set_content(Adw.NavigationPage(title="Keys", child=ctv))
        self.nav.connect("row-selected", self._nav)
        self.nav.select_row(self.nav.get_row_at_index(0))
        import os
        if os.environ.get("KEYRING_SECTION"):  # for screenshots/tests
            self.show_section(os.environ["KEYRING_SECTION"])

    def _nav(self, _lb, row) -> None:
        if row is None:
            return
        sid = row.section
        self.stack.set_visible_child_name(sid)
        self.content_title.set_text(dict((s, t) for s, t, _ in SECTIONS)[sid])
        self.add_btn.set_visible(sid == "keys")
        if sid in ("keys", "activity", "model", "settings") and self.built:
            self.pages[sid].refresh()

    def show_section(self, sid: str) -> None:
        for i, (s, _, _) in enumerate(SECTIONS):
            if s == sid:
                self.nav.select_row(self.nav.get_row_at_index(i))
