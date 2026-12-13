from __future__ import annotations

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")

from gi.repository import Adw, Gio, GLib  # noqa: E402

from . import APP_ID  # noqa: E402
from .style import Styler  # noqa: E402
from .window import KeyringWindow  # noqa: E402


class KeyringApp(Adw.Application):
    """Deliberately tiny D-Bus surface: the only actions just show the window or quit.
    Nothing reachable over D-Bus (or from a notification) can approve or loosen anything."""

    def __init__(self) -> None:
        super().__init__(application_id=APP_ID, flags=Gio.ApplicationFlags.DEFAULT_FLAGS)
        self.win: KeyringWindow | None = None
        self.notified: set[str] = set()
        self.styler = None

    def do_startup(self):
        Adw.Application.do_startup(self)
        self.styler = Styler()
        show = Gio.SimpleAction.new("show", None)
        show.connect("activate", lambda *_: self.present())
        self.add_action(show)
        quit_ = Gio.SimpleAction.new("quit", None)
        quit_.connect("activate", lambda *_: self.quit())
        self.add_action(quit_)
        self.set_accels_for_action("app.quit", ["<Primary>q"])
        self.hold()  # keep polling for approvals after the window is closed

    def present(self) -> None:
        if self.win is None:
            self.win = KeyringWindow(self, self.notify_approval, self.clear_notifications)
            # closing hides the window instead of destroying it, so reopening from the
            # app grid / a notification shows it again (the app keeps running to poll approvals)
            self.win.set_hide_on_close(True)
        self.win.present()

    def do_activate(self):
        self.present()

    def notify_approval(self, p: dict) -> None:
        if p["id"] in self.notified:
            return
        self.notified.add(p["id"])
        n = Gio.Notification.new(f"Claude wants to use {', '.join(p['secrets'])}")
        cmd = p["command"]
        n.set_body(cmd if len(cmd) < 160 else cmd[:157] + "…")
        n.set_priority(Gio.NotificationPriority.URGENT)
        n.set_default_action("app.show")  # opens the window; no approve/deny buttons here on purpose
        self.send_notification("approval-" + p["id"], n)

    def clear_notifications(self, live_ids: set[str]) -> None:
        for rid in list(self.notified):
            if rid not in live_ids:
                self.withdraw_notification("approval-" + rid)
                self.notified.discard(rid)
