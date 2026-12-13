# Keyring (claude-vault)

**Let Claude Code use your API keys without ever seeing them.** claude-vault is a small local daemon plus an MCP
server. Claude only knows key *names*; when it needs one it asks the vault to run a command, and the vault injects
the value from GNOME Keyring as an environment variable, scrubs the output before Claude reads it, and records the
call in a signed, hash-chained log. Each key has a policy (`allow` / `ask` / `deny`) and an optional command
allowlist; anything unusual is sent to you on Telegram for a one-tap answer or a one-time code. A local decision
model ("Laya") learns from your answers, and **Keyring**, a GTK4/libadwaita desktop app, plus a localhost web UI
let you manage keys, approvals and history. No more plaintext `.env` files lying around for an agent to read.

> **Scope, honestly:** this protects against *accidental* exposure (keys in files, shell history, transcripts or
> Claude's context, or printed by mistake) and makes every use visible and approvable. Against a deliberately
> misbehaving agent it is only meaningful together with Claude Code's sandbox and the deny rules below, because
> anything running as your user can otherwise ask the keyring directly. See
> [Threat model, honestly](#threat-model-honestly).

Linux (GNOME Keyring) for now; macOS (Keychain) is planned and the code is written to be portable.

## Screenshots

All screenshots show a throwaway demo vault with fake keys (`sk-demo-not-a-real-key` and friends).

| Keys and policies | Approval waiting for you |
|---|---|
| ![Keyring app: keys list with allow/ask/deny policies and a validated command allowlist](docs/images/app-keys.png) | ![Keyring app: pending approval showing the exact command, Claude's reason, folder, rule checks and the decision model's opinion](docs/images/app-approvals.png) |
| **Activity (signed, chained audit log)** | **Decision model (Laya)** |
| ![Keyring app: activity log with approved and denied requests and who decided](docs/images/app-activity.png) | ![Keyring app: decision model page, untrained and advisory only](docs/images/app-model.png) |
| **Settings** | **Web UI: keys** |
| ![Keyring app: settings with Telegram status, approval timeout and remembered approvals](docs/images/app-settings.png) | ![Web UI on 127.0.0.1: keys table](docs/images/web-keys.png) |
| **Web UI: history** | **Web UI: settings** |
| ![Web UI: history with outcomes, reasons and training labels](docs/images/web-history.png) | ![Web UI: settings](docs/images/web-settings.png) |

## How it works

```mermaid
flowchart LR
    C["Claude Code"] -- "MCP: list_secrets / run_with_secrets<br/>(key names only)" --> M["claude-vault-mcp"]
    M -- "unix socket (0600)" --> D["claude-vault daemon"]
    D --> R{"rules + allowlist"}
    R -- "deny" --> X["denied, logged"]
    R -- "allow + matches allowlist" --> RUN
    R -- "ask / risky" --> L["Laya decision model<br/>(advisory until trained)"]
    L --> H["you: Telegram buttons<br/>or Keyring app + one-time code"]
    H -- "approve" --> RUN["run command with key<br/>as env var"]
    H -- "deny / timeout" --> X
    K[("GNOME Keyring<br/>values")] -. "injected at run time" .-> RUN
    RUN --> S["scrub output<br/>(raw, base64, hex, URL, JSON)"]
    S -- "clean output" --> C
    D --> A[("audit.jsonl<br/>HMAC hash chain")]
    D --> UI["Keyring app (admin socket)<br/>web UI 127.0.0.1:8737"]
```

1. Claude calls `run_with_secrets` with a command such as
   `curl -H "Authorization: Bearer $OPENAI_API_KEY" https://api.openai.com/v1/models` and the key names it needs.
2. The daemon checks policies and the key's command allowlist, flags risky shapes (env dumps, `echo $KEY`, pipes
   into `base64`, keys in URLs, ...) and, for `ask` keys, consults Laya and then you.
3. If approved, it runs the command with the values as environment variables, scrubs every encoding of the
   values from stdout/stderr, and returns the result. Values never travel to Claude, to Telegram or to the UIs.
4. Every decision and admin change is appended to an HMAC-signed, numbered hash chain, verified every 10 minutes
   and anchored to Telegram hourly.

## Features

* **Keys stay out of Claude's context**: values live in GNOME Keyring (encrypted at rest); Claude sees names only.
* **Per-key policies**: `allow` (auto-run only for a single simple command fully matching an allowlist),
  `ask` (rules, then Laya, then you) and `deny`.
* **Safe command allowlists**: regexes are validated on save so they can't admit extra arguments, hosts or options.
* **Output scrubbing**: raw, base64 at any alignment, URL-encoded, hex and JSON-escaped forms of every key.
* **Telegram approvals and alerts**: Approve / Always allow here / Deny buttons; one-time codes for the app.
* **Tamper-evident audit log**: HMAC-signed, chained and numbered entries with Telegram anchors.
* **Laya, a local decision model**: advisory until trained on your own decisions; versioned with rollback.
* **Keyring desktop app** (GTK4/libadwaita) and a **web UI** on `127.0.0.1:8737`; neither can approve or
  loosen anything without a Telegram code.
* **`.env` import**, key rotation and rename, remembered per-folder approvals, systemd user service.

## Quick start

```bash
git clone https://github.com/Current-cmd/Keyring.git claude-vault && cd claude-vault
uv sync                                        # add --extra model for the Laya decision model
cp systemd/claude-vault.service ~/.config/systemd/user/
systemctl --user enable --now claude-vault
claude mcp add --scope user claude-vault -- /usr/bin/env -u PYTHONPATH $PWD/.venv/bin/claude-vault-mcp
claude-vault add OPENAI_API_KEY --policy ask   # value at a hidden prompt, never through Claude
claude-vault telegram setup                    # optional but recommended; then restart the daemon
```

Then ask Claude Code for the task ("list my OpenAI models"). Add the [deny rules](#threat-model-honestly) to
`~/.claude/settings.json` and turn on Claude Code's sandbox. Full details in [Setup](#setup) and, for the desktop
app, [app/README.md](app/README.md).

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

Full user guide: [app/README.md](app/README.md).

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
