"""Keyring: a thin GTK4/libadwaita front end for the claude-vault daemon.

It talks only to the daemon's admin socket. It never touches the keyring or vault files,
and it cannot approve requests or loosen security by itself: those need a one-time code
that the daemon sends to Telegram.
"""
APP_ID = "io.github.anoushk.Keyring"
