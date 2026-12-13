# claude-vault

Give Claude (Claude Code / Claude Desktop) your API keys **without ever showing them to Claude**, and without
plaintext `.env` files. Every use is checked, optionally approved from your phone, and written to a
tamper-evident log.

```
Claude ──MCP──► claude-vault-mcp ──unix socket──► claude-vault daemon
                                                   ├─ rules  →  Laya decision model  →  you (Telegram buttons)
                                                   ├─ GNOME Keyring (values, encrypted at rest)
                                                   ├─ runs the command with keys as env vars, scrubs the output
                                                   ├─ audit.jsonl (hash-chained)
                                                   └─ web UI on 127.0.0.1:8737
```

Linux (GNOME Keyring) for now; macOS (Keychain) is planned and the code is written to be portable.

## Daily use

| | |
|---|---|
| Add a key | `claude-vault add OPENAI_API_KEY -d "dev key" --policy ask` (value at a hidden prompt), or the web UI |
| Import a `.env` | `claude-vault import .env` (offers to wipe the file afterwards) |
| Open the UI | `claude-vault ui` |
| See history | `claude-vault log` · tamper check: `claude-vault log --verify` |
| Train the model | UI → Model → *Train on my decisions*, or `claude-vault train` |
| Daemon | `systemctl --user status|restart claude-vault` · logs: `journalctl --user -u claude-vault` |

In Claude Code just ask for the task ("list my OpenAI models"); Claude calls `run_with_secrets` with a command like
`curl -H "Authorization: Bearer $OPENAI_API_KEY" …`.

## Policies

* **allow**: runs automatically **only** when the command is a single *simple* command (no `;` `|` `&&` `$(…)`
  backticks, redirects, `${…}` tricks, backslashes or `$'…'`), references keys only as plain `$NAME`, and **fully
  matches the key's command allowlist**. An `allow` key without an allowlist never auto-runs. Everything else goes
  to you. (A red-team review showed that a shell can always launder a key copied into another variable, so a
  denylist of "dangerous" patterns can't be the boundary; the allowlist is.)
* **ask**: rules → Laya → you. Before Laya is trained on your decisions it is **advisory only**: it can block
  clearly harmful requests but never approves. After training it auto-approves only what its own calibrated
  `route` marks as safe; everything else comes to you on Telegram.
* **deny**: never used.
* Per-key **command allowlist** (regex, must match the *whole* command), e.g.
  `curl -sS -H "Authorization: Bearer \$OPENAI_API_KEY" https://api\.openai\.com/v1/[a-z/]+`.
  Required for `allow`; for `ask` keys it's an extra restriction. Patterns are **validated when saved** so they
  can't admit an extra argument: no `.` (escape dots as `\.`), no `\S`/`\s`, no negated `[^…]` classes, no class
  that matches a space or quote, and no class that could start a token with `-`. (Red-team round 3 showed that with
  a loose pattern like `…/v1/.*`, curl itself can leak the key via a second URL, `-K`, `--libcurl` or `--trace`.)

## Setup

```bash
cd ~/Developer/claude-vault
uv sync --extra model                       # Laya + a PyTorch build that supports the GTX 1060
cp systemd/claude-vault.service ~/.config/systemd/user/
systemctl --user enable --now claude-vault
claude mcp add --scope user claude-vault -- /usr/bin/env -u PYTHONPATH $PWD/.venv/bin/claude-vault-mcp
claude-vault telegram setup                 # bot token at a hidden prompt; then restart the daemon
```

## Threat model, honestly

What it protects against:
* keys sitting in plaintext files, shell history, or Claude's context / transcripts
* Claude *accidentally* printing a key (output scrubbing covers raw, base64 at any alignment, URL, hex, JSON)
* risky or unusual uses going unnoticed (rules, Laya, Telegram approvals and alerts)
* silent edits to the history: entries are HMAC-signed with a key in the keyring and numbered; the daemon checks
  the log every 10 minutes, alerts you on Telegram if it fails, and posts an hourly *anchor* (entry number + hash)
  to Telegram so deleting the newest entries is detectable too

What it does **not** fully protect against:
* **Network egress isn't sandboxed.** Ubuntu 24.04's AppArmor blocks unprivileged network namespaces, so commands
  can't be confined to specific hosts without root. The allowlist is what limits where an `allow` key can be sent.
* An approved command that legitimately receives a key can of course use it; only approve what you'd run yourself.
* Any program running as your user can ask the keyring for a value. Claude's own Bash tool runs as you, so add the
  Claude Code deny rules below and keep important keys on `ask`.
* A command that deliberately transforms a key (e.g. reversing it) can get past the scrubber. That's why such
  commands are flagged by the rules and sent to you.
* Laya learns from *your* decisions. If you approve bad requests, it learns bad habits. Retrained versions are kept
  and you can roll back on the Model page.
* Telegram's servers see approval messages: key names and command text, never values. Very long commands are shown
  as start + end with the length, so check unusual ones in the web UI.
* Someone running as your user who can read the keyring could forge audit entries; the Telegram anchors are the
  part that stays out of their reach.

Recommended `~/.claude/settings.json` deny rules (stop Claude reading the keyring or the vault's files directly):

```json
{
  "permissions": {
    "deny": [
      "Bash(secret-tool:*)", "Bash(keyring:*)", "Bash(python -m keyring:*)", "Bash(python3 -m keyring:*)",
      "Bash(claude-vault:*)", "Bash(*/claude-vault:*)",
      "Read(~/.config/claude-vault/**)", "Edit(~/.config/claude-vault/**)",
      "Read(~/.local/state/claude-vault/**)", "Edit(~/.local/state/claude-vault/**)",
      "Edit(~/.local/share/claude-vault/**)", "Edit(~/Developer/claude-vault/src/**)"
    ]
  }
}
```

## Development

```bash
env -u PYTHONPATH uv run pytest -q     # tests use an in-memory keyring and never touch your real one
```

## Keyring desktop app (`app/keyring_app`)

A GTK4/libadwaita window (`~/.local/bin/keyring-app`) for keys, approvals, activity, the decision model and settings.
It is a thin client: system python + `gi` only, and it talks **only** to the daemon's admin socket
`$XDG_RUNTIME_DIR/claude-vault-admin.sock` (0600). The MCP socket has no admin endpoints. Values are only ever sent *to*
the daemon; no endpoint returns one.

**Security model, stated plainly: the app is a convenience UI, not an authority.** Claude Code runs as you, so anything
it can do to the desktop (drive the window, call D-Bus actions, impersonate the app process) it can do to this app.
Therefore the app can never approve a request or loosen security on its own:

* **Approvals**: the app can show pending requests and **deny** them. To approve, the daemon sends a one-time 6-digit
  code to your Telegram chat, bound to that request and that answer; the app must send it back (single use, 3 attempts,
  expires with the request). Without Telegram configured, approving from the app is refused.
* **Loosening** (deny to ask/allow, ask to allow, adding an `allow` key, setting/changing/removing an allowlist, training
  or activating a decision model) needs a Telegram code bound to a hash of that exact change, and every loosening is
  alerted on Telegram. Without Telegram it is refused (use the CLI in your own terminal).
* Tightening, deleting, rotating a value, renaming, editing a description, removing remembered approvals and denying
  need no code. Every admin call is audited with `via="app"`.
* The admin socket also checks `SO_PEERCRED` (same uid) and that the peer's `/proc/<pid>/cmdline` is the Keyring app;
  other peers get 403, an audit entry and an alert. This is weak defence in depth only: a same-user process can spoof
  a cmdline (same limit as the keyring itself). The app sets `PR_SET_DUMPABLE=0` and exposes no approve/loosen D-Bus
  action or notification button; notifications only open the window.

Recommended Claude Code deny rule (in `~/.claude/settings.json`): `Read(//run/user/1000/claude-vault-admin.sock)`
and `Bash(*claude-vault-admin.sock*)`.
