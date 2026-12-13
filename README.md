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

Linux (GNOME Keyring) only for now. The protections described below rely on Linux features (seccomp, bubblewrap).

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
./scripts/deploy.sh                            # installs a copy in ~/.local/share/claude-vault-app, starts the daemon
CV=~/.local/share/claude-vault-app/venv/bin
claude mcp add --scope user claude-vault -- /usr/bin/env -u PYTHONPATH $CV/claude-vault-mcp
$CV/claude-vault add OPENAI_API_KEY --policy ask   # value at a hidden prompt, never through Claude
$CV/claude-vault telegram setup                    # needed to approve anything; then restart the daemon
$CV/claude-vault protect install                   # Claude Code sandbox + deny rules + guard hooks
$CV/claude-vault doctor
```

Then start a new Claude Code session and ask for the task ("list my OpenAI models"). Full details in
[Setup](#setup) and, for the desktop app, [app/README.md](app/README.md).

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
uv sync --extra model                 # dev venv (Laya + a PyTorch build that supports the GTX 1060), for tests
git commit ...                        # deploy refuses uncommitted changes
./scripts/deploy.sh                   # non-editable install in ~/.local/share/claude-vault-app, installs + restarts the unit
claude mcp add --scope user claude-vault -- /usr/bin/env -u PYTHONPATH \
    ~/.local/share/claude-vault-app/venv/bin/claude-vault-mcp
claude-vault telegram setup           # bot token at a hidden prompt; then restart the daemon
claude-vault protect install          # Claude Code sandbox + deny rules + guard hooks (start a new session after)
claude-vault doctor                   # says "protected" only if every check passes
```

Run `deploy.sh`, `telegram setup` and `protect install` in your own terminal, not through Claude. The daemon runs
from a copy outside the repo, so editing `src/` changes nothing until you deploy again. (`claude-vault` here is
`~/.local/share/claude-vault-app/venv/bin/claude-vault`; put it on your PATH or call it by that path.)

## Threat model, honestly

Two different promises, depending on one setting:

* **Without Claude Code's sandbox** the vault guards against *accidents*: keys never sit in files or in Claude's
  context, output is scrubbed, every use is gated and audited. But Claude's Bash tool runs as you, and anything
  running as you can read the GNOME keyring over D-Bus, edit the vault's files, or restart the daemon. A
  misbehaving or prompt-injected agent can go around the vault.
* **With the sandbox** (`claude-vault protect install`, check with `claude-vault doctor`) Claude's commands run in
  bubblewrap with every Unix socket blocked (so no D-Bus/keyring, no systemd user manager, no docker.sock), the
  vault's and keyring's files hidden, writes limited to the project and temp dirs, and no way to run unsandboxed
  (`allowUnsandboxedCommands: false`, `failIfUnavailable: true`). The vault's MCP server runs outside the sandbox,
  so `run_with_secrets` is then the only way to use a key. A PreToolUse hook adds a second, weaker layer of
  pattern checks and explains refusals to Claude.

What the vault does for every command it runs:
* minimal environment: no `DBUS_SESSION_BUS_ADDRESS`, `LD_PRELOAD`, `BASH_ENV`, `NODE_OPTIONS`, `PYTHON*`... only
  `HOME`, locale, `TERM`, a fixed system `PATH`, the requested keys and any variable a key explicitly passes
  through (`env_passthrough`, e.g. `SSH_AUTH_SOCK`)
* the calling agent's `PATH` is ignored; the program a command starts is resolved, shown on the approval card
  (with a warning and hash if it isn't a root-owned system program), audited, and bound into "always allow"
* a seccomp filter forbids creating Unix sockets, so an approved command for key A can't read key B from the
  keyring (per-key opt-out `allow_unix_sockets` for ssh-agent users)
* `allow` keys auto-run only a simple command that fully matches the key's allowlist **and** starts a root-owned
  system program; it then runs without a shell, with `$NAME` expanded exactly
* output is scrubbed against **every** stored key (raw, base64 at any alignment, URL, hex with any separator,
  JSON, plus cheap transforms), after stripping ANSI codes and invisible characters; redactions are counted,
  audited and alerted
* approval cards show control/bidi characters as `\u{...}`; commands too long to show in full can only be denied
* the audit log is HMAC-signed, numbered, checked every 10 minutes, with hourly anchors sent to Telegram

What it does **not** protect against:
* **An approved command can use the key it was given**, including sending it somewhere else or writing it to a
  file. Network egress isn't filtered per key yet. Only approve what you'd run yourself; the allowlist is what
  limits where an `allow` key can go.
* **`/proc/<pid>/environ`** of a running approved command is readable by other processes running as you (outside
  the sandbox).
* **docker / lxd group membership is root-equivalent.** Inside the sandbox their sockets are blocked; anything
  running as you outside it can use them to read every file.
* A command that deliberately transforms a key in an unusual way can get past the scrubber.
* Laya learns from *your* decisions; bad approvals teach it bad habits. It never auto-approves a program that
  hasn't been used with that key before, labels from the Keyring app need a Telegram code, and old versions can be
  rolled back on the Model page.
* Telegram's servers see approval messages (key names and command text, never values). Whoever controls your
  Telegram account can approve requests. Never give a one-time code to Claude.
* Someone running as you outside the sandbox who can read the keyring could forge audit entries; the Telegram
  anchors are the part that stays out of their reach.
* The sandbox applies to Claude Code sessions that use these settings. Other agents or tools you run as yourself
  aren't covered.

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
