from __future__ import annotations

import threading
from datetime import datetime, timezone
from typing import Callable

from gi.repository import Pango, Adw, GLib, Gtk

from .client import Api, ApiError, Offline


def mk_label(text: str = "", *classes: str, xalign: float = 0, wrap: bool = False, selectable: bool = False,
             ellipsize: bool = False) -> Gtk.Label:
    lbl = Gtk.Label(label=text, xalign=xalign, wrap=wrap, selectable=selectable)
    if wrap:
        lbl.set_wrap_mode(Pango.WrapMode.WORD_CHAR)  # WORD_CHAR
    if ellipsize:
        lbl.set_ellipsize(Pango.EllipsizeMode.END)  # END
    for c in classes:
        lbl.add_css_class(c)
    return lbl


def eyebrow(text: str) -> Gtk.Label:
    return mk_label(text.upper(), "eyebrow")


def vbox(spacing: int = 12, *children: Gtk.Widget, margin: int = 0) -> Gtk.Box:
    b = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=spacing)
    for c in children:
        b.append(c)
    if margin:
        for side in ("top", "bottom", "start", "end"):
            getattr(b, f"set_margin_{side}")(margin)
    return b


def card(child: Gtk.Widget, pad: int = 18) -> Gtk.Box:
    for side in ("top", "bottom", "start", "end"):
        getattr(child, f"set_margin_{side}")(pad)
    b = vbox(0, child)
    b.add_css_class("card-box")
    return b


def hbox(spacing: int = 8, *children: Gtk.Widget) -> Gtk.Box:
    b = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=spacing)
    for c in children:
        b.append(c)
    return b


def button(text: str, *classes: str, on_click: Callable | None = None) -> Gtk.Button:
    b = Gtk.Button(label=text)
    for c in classes:
        b.add_css_class(c)
    if on_click:
        b.connect("clicked", lambda *_: on_click())
    return b


def note(kind: str, text: str = "", markup: bool = False) -> tuple[Gtk.Box, Gtk.Label]:
    lbl = Gtk.Label(xalign=0, wrap=True, hexpand=True)
    lbl.set_wrap_mode(Pango.WrapMode.WORD_CHAR)
    if markup:
        lbl.set_markup(text)
    else:
        lbl.set_text(text)
    box = hbox(10, lbl)
    box.add_css_class("note")
    box.add_css_class(f"note-{kind}")
    return box, lbl


def clear(box: Gtk.Box) -> None:
    child = box.get_first_child()
    while child is not None:
        nxt = child.get_next_sibling()
        box.remove(child)
        child = nxt


def fmt_when(ts: str | None) -> str:
    if not ts:
        return "never"
    try:
        d = datetime.fromisoformat(ts).astimezone()
    except ValueError:
        return ts
    return d.strftime("%-d %b %H:%M")


def tidy_path(p: str | None) -> str:
    import os
    if not p:
        return ""
    home = os.path.expanduser("~")
    return "~" + p[len(home):] if p == home or p.startswith(home + "/") else p


def esc(s: str) -> str:
    return GLib.markup_escape_text(s)


class Ctx:
    """Shared services for every page: the API, background calls, toasts and code prompts."""

    def __init__(self, window: Adw.ApplicationWindow, toasts: Adw.ToastOverlay, on_offline: Callable[[], None]) -> None:
        self.api = Api()
        self.window = window
        self.toasts = toasts
        self.on_offline = on_offline

    def toast(self, msg: str) -> None:
        self.toasts.add_toast(Adw.Toast(title=msg, timeout=5))

    def run(self, fn: Callable, ok: Callable | None = None, err: Callable | None = None) -> None:
        def work():
            try:
                res, exc = fn(), None
            except Exception as e:  # noqa: BLE001
                res, exc = None, e
            GLib.idle_add(done, res, exc)

        def done(res, exc):
            if exc is None:
                if ok:
                    ok(res)
            elif isinstance(exc, Offline):
                self.on_offline()
            elif err and err(exc) is not False:
                pass
            elif isinstance(exc, ApiError):
                self.toast(str(exc))
            else:
                self.toast(f"{type(exc).__name__}")
            return False
        threading.Thread(target=work, daemon=True).start()

    def coded(self, make: Callable[[str | None], object], ok: Callable | None = None, tries: int = 3) -> None:
        """Run make(code). If the daemon answers 428 it has sent a one-time code to Telegram:
        ask for it and run make(code) again. The app can't loosen anything without that code."""
        def attempt(code, left):
            def err(exc):
                if isinstance(exc, ApiError) and exc.needs_code and left > 0:
                    self.ask_code(lambda c: attempt(c, left - 1))
                    return True
                if isinstance(exc, ApiError) and exc.status == 403 and code and left > 0 and "wrong code" in str(exc):
                    self.toast(str(exc))
                    self.ask_code(lambda c: attempt(c, left - 1))
                    return True
                return False
            self.run(lambda: make(code), ok, err)
        attempt(None, tries)

    def ask_code(self, submit: Callable[[str], None]) -> None:
        dlg = Adw.AlertDialog(heading="Confirm on Telegram",
                              body="A 6-digit code was sent to your Telegram chat. Enter it to confirm this exact change. "
                                   "It works once and expires in 5 minutes.")
        entry = Gtk.Entry(placeholder_text="000000", max_length=6, input_purpose=Gtk.InputPurpose.DIGITS, xalign=0.5)
        entry.add_css_class("mono-entry")
        dlg.set_extra_child(entry)
        dlg.add_response("cancel", "Cancel")
        dlg.add_response("ok", "Confirm")
        dlg.set_response_appearance("ok", Adw.ResponseAppearance.SUGGESTED)
        dlg.set_default_response("ok")
        done = [False]

        def finish():
            if not done[0] and entry.get_text().strip():
                done[0] = True
                submit(entry.get_text().strip())

        def on_activate(*_):
            finish()
            dlg.close()
        entry.connect("activate", on_activate)

        def resp(_d, r):
            if r == "ok":
                finish()
        dlg.connect("response", resp)
        dlg.present(self.window)

    def confirm(self, heading: str, body: str, action: str, on_yes: Callable[[], None], destructive: bool = True) -> None:
        dlg = Adw.AlertDialog(heading=heading, body=body)
        dlg.add_response("cancel", "Cancel")
        dlg.add_response("yes", action)
        dlg.set_response_appearance("yes", Adw.ResponseAppearance.DESTRUCTIVE if destructive else Adw.ResponseAppearance.SUGGESTED)
        dlg.connect("response", lambda _d, r: on_yes() if r == "yes" else None)
        dlg.present(self.window)
