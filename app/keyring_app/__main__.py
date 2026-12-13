import ctypes
import sys


def _harden() -> None:
    # PR_SET_DUMPABLE = 4: other same-user processes can't ptrace us or read our memory
    try:
        ctypes.CDLL("libc.so.6", use_errno=True).prctl(4, 0, 0, 0, 0)
    except OSError:
        pass


def main() -> int:
    _harden()
    from gi.repository import GLib

    from . import APP_ID
    # X11 WM_CLASS comes from the program name; match the .desktop StartupWMClass so the dock groups/raises us
    GLib.set_prgname(APP_ID)
    from .app import KeyringApp
    return KeyringApp().run(sys.argv)


if __name__ == "__main__":
    sys.exit(main())
