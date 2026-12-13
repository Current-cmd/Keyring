"""WärmeWert styling: Kalk (light) / Basalt (dark) via a Gtk.CssProvider."""

from string import Template

from gi.repository import Adw, Gdk, Gtk

LIGHT = dict(ground="#F4EFE6", surface="#EAE2D3", line="#CFC5B2", ink="#1B1A17", muted="#5C564C",
             glut="#D9471F", glutdeep="#B5381A", bernstein="#E9A23B", quelle="#24566B", onaccent="#F4EFE6",
             tal="#F2D4C4", bruecke="#CFE0E5", block="#1B1A17", blocktext="#F4EFE6")
DARK = dict(ground="#171614", surface="#24221F", line="#3A3732", ink="#F4EFE6", muted="#B5AD9F",
            glut="#F0683F", glutdeep="#F0683F", bernstein="#F0B454", quelle="#7FB6C9", onaccent="#171614",
            tal="#4A2A20", bruecke="#1F3A44", block="#0E0D0C", blocktext="#F4EFE6")

CSS = Template(r"""
@define-color window_bg_color $ground;
@define-color window_fg_color $ink;
@define-color view_bg_color $ground;
@define-color view_fg_color $ink;
@define-color headerbar_bg_color $surface;
@define-color headerbar_fg_color $ink;
@define-color headerbar_border_color $line;
@define-color headerbar_backdrop_color $surface;
@define-color sidebar_bg_color $ground;
@define-color sidebar_fg_color $ink;
@define-color sidebar_backdrop_color $ground;
@define-color sidebar_border_color $line;
@define-color card_bg_color $ground;
@define-color card_fg_color $ink;
@define-color popover_bg_color $ground;
@define-color popover_fg_color $ink;
@define-color dialog_bg_color $ground;
@define-color dialog_fg_color $ink;
@define-color accent_bg_color $quelle;
@define-color accent_color $quelle;
@define-color accent_fg_color $onaccent;
@define-color destructive_bg_color $glutdeep;
@define-color destructive_color $glutdeep;
@define-color destructive_fg_color $onaccent;
@define-color warning_bg_color $bernstein;
@define-color borders $line;

window, .background { font-family: "IBM Plex Sans", "Noto Sans", sans-serif; }
* { box-shadow: none; text-shadow: none; }
headerbar, toolbarview > .top-bar { border-bottom: 1px solid $line; }
.sidebar-pane, .sidebar-pane > * { background: $ground; }
.sidebar-pane { border-right: 1px solid $line; }

.title-font, .page-title { font-family: "Fraunces", "Georgia", serif; font-weight: 500; letter-spacing: -0.4px; }
.page-title { font-size: 34px; }
.app-title { font-family: "Fraunces", "Georgia", serif; font-weight: 500; font-size: 19px; }
.dialog-title { font-family: "Fraunces", "Georgia", serif; font-weight: 500; font-size: 20px; }
.mono { font-family: "IBM Plex Mono", monospace; }
.eyebrow { font-family: "IBM Plex Mono", monospace; font-size: 11.5px; letter-spacing: 1.5px; color: $muted; }
.muted { color: $muted; }
.small { font-size: 13px; }
.key-name { font-family: "IBM Plex Mono", monospace; font-weight: 500; font-size: 15px; }

.nav-row { padding: 9px 12px; border-radius: 6px; margin: 1px 0; }
.nav-list, .nav-list row { background: transparent; }
.nav-list row { border-radius: 6px; }
.nav-list row:selected, .nav-list row:selected:hover { background: $surface; color: $ink; font-weight: 600; }
.nav-list row:hover { background: alpha($surface, 0.6); }
.count-badge { background: $bernstein; color: #1B1A17; border-radius: 11px; min-width: 22px; min-height: 22px;
  font-family: "IBM Plex Mono", monospace; font-size: 12px; font-weight: 500; padding: 0 5px; }
.count-plain { font-family: "IBM Plex Mono", monospace; font-size: 13px; color: $muted; }
.band { min-height: 8px; border-radius: 2px; }
.band-1 { background: $quelle; }
.band-2 { background: $bruecke; }
.band-3 { background: $line; }

.status-on { color: $quelle; } .status-off { color: $glutdeep; }
.status-label { font-family: "IBM Plex Mono", monospace; font-size: 12px; letter-spacing: 1px; }
.dot { min-width: 8px; min-height: 8px; border-radius: 4px; }
.dot-on { background: $quelle; } .dot-off { background: $glutdeep; }

.card-box { border: 1px solid $line; border-radius: 6px; background: $ground; }
.keylist { border: 1px solid $line; border-radius: 6px; background: $ground; }
.keylist row { padding: 0; border-bottom: 1px solid $line; background: transparent; }
.keylist row:last-child { border-bottom: none; }
.keylist row:selected { background: $surface; color: $ink; }
.keylist row:hover { background: alpha($surface, 0.6); }
.tag { font-family: "IBM Plex Mono", monospace; font-size: 11px; letter-spacing: 1px; padding: 1px 7px; border-radius: 2px; }
.tag-allow { background: $bruecke; color: $quelle; }
.tag-ask { background: $bernstein; color: #1B1A17; }
.tag-deny { background: $tal; color: $glutdeep; }

button { border-radius: 6px; font-weight: 600; box-shadow: none; background-image: none; }
button.primary-btn { background: $quelle; color: $onaccent; border: 0; min-height: 36px; padding: 0 18px; }
button.primary-btn:hover { background: mix($quelle, $ground, 0.88); }
button.danger-btn { background: $glutdeep; color: $onaccent; border: 0; min-height: 36px; padding: 0 18px; }
button.danger-btn:hover { background: mix($glutdeep, $ground, 0.88); }
button.outline-btn { background: transparent; border: 1px solid $ink; color: $ink; min-height: 36px; padding: 0 16px; }
button.quiet-btn { background: transparent; border: 1px solid $line; color: $ink; min-height: 32px; }
button.big { min-height: 44px; font-size: 15px; }
button:disabled { opacity: 0.5; }
button.seg { border-radius: 0; background: transparent; border: 1px solid $line; color: $ink; min-height: 34px; padding: 0 16px; margin-left: -1px; }
button.seg.first { border-radius: 6px 0 0 6px; margin-left: 0; }
button.seg.last { border-radius: 0 6px 6px 0; }
button.seg:checked.seg-allow { background: $bruecke; color: $quelle; border-color: $quelle; }
button.seg:checked.seg-ask { background: $bernstein; color: #1B1A17; border-color: $bernstein; }
button.seg:checked.seg-deny { background: $tal; color: $glutdeep; border-color: $glutdeep; }
button.chip { background: transparent; border: 1px solid $line; color: $ink; padding: 3px 14px; min-height: 30px; }
button.chip:checked { background: $ink; color: $ground; border-color: $ink; }
button.link-btn { background: transparent; border: 0; color: $quelle; padding: 0 4px; min-height: 28px; }

entry, .field { border: 1px solid $line; border-radius: 6px; background: $ground; box-shadow: none; min-height: 38px; }
entry.mono-entry { font-family: "IBM Plex Mono", monospace; font-size: 13px; }
entry.invalid { border: 2px solid $glutdeep; }
entry.valid { border: 1px solid $quelle; }
entry:focus-within { outline: none; border-color: $quelle; }
.row-entry { border: 1px solid $line; border-radius: 6px; margin: 0; }
list.boxed-list, .boxed-list { border: 1px solid $line; border-radius: 6px; background: $ground; box-shadow: none; }
.boxed-list > row { background: transparent; }

.note { padding: 12px 14px; border-radius: 6px; }
.note-good { background: $bruecke; }
.note-bad { background: $tal; }
.note-neutral { background: $surface; }
.note-wait { background: alpha($bernstein, 0.28); }

.cmd-block { padding: 16px 18px; border-radius: 6px; background: $block; color: $blocktext;
  font-family: "IBM Plex Mono", monospace; font-weight: 500; font-size: 14px; }
.cmd-block label { color: $blocktext; }
progressbar.countdown trough { min-height: 6px; border-radius: 2px; background: $surface; border: 0; }
progressbar.countdown progress { min-height: 6px; border-radius: 2px; background: $bernstein; border: 0; }

.table-head { background: $surface; padding: 9px 14px; border-bottom: 1px solid $line; }
.table-row { padding: 10px 14px; border-bottom: 1px solid $line; }
.table-row.denied { background: $tal; }
.outcome-ok { color: $quelle; font-weight: 600; }
.outcome-bad { color: $glutdeep; font-weight: 600; }
.stat-num { font-family: "Fraunces", serif; font-size: 26px; font-weight: 500; }
.splitline { border-right: 1px solid $line; }
dialog.keyring-dialog, .keyring-dialog { border-radius: 14px; }
toast { background: $ink; color: $ground; border-radius: 6px; }
""")


def build_css(dark: bool) -> str:
    return CSS.substitute(DARK if dark else LIGHT)


class Styler:
    def __init__(self) -> None:
        self.provider = Gtk.CssProvider()
        self.sm = Adw.StyleManager.get_default()
        Gtk.StyleContext.add_provider_for_display(
            Gdk.Display.get_default(), self.provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
        self.sm.connect("notify::dark", lambda *_: self.apply())
        self.apply()

    def apply(self) -> None:
        self.provider.load_from_string(build_css(self.sm.get_dark()))
