"""Claude Code hooks: a speed bump in front of the vault, not the boundary.

The boundary is Claude Code's sandbox (no Unix sockets, vault dirs hidden). These hooks add a second layer that
also works where the sandbox is off, and they explain to Claude *why* something was refused:

  PreToolUse  (python -I -m claude_vault.hook pre)
      refuses a tool call whose input
        * reaches for the keyring, the vault's files/sockets/install, D-Bus, docker/lxd or the deploy script, or
        * contains the value of any stored key (or a common encoding of it).
      Fails closed: input it can't parse is refused.
  PostToolUse (python -I -m claude_vault.hook post)
      if a tool's output contains a stored key value, tells the daemon so it alerts you on Telegram. (Built-in tool
      output can't be rewritten by hooks, so this is detection only; rotate the key.)

Pattern matching can be dodged by a determined agent (e.g. writing a script and running it); that's why the
sandbox matters. Install with `claude-vault protect install`.
"""

from __future__ import annotations

import json
import re
import sys
from typing import Any

# ---- what a tool call must not touch -------------------------------------------------------------
_PATTERNS: list[tuple[str, str]] = [
    (r"\.local/share/keyrings\b", "the GNOME keyring files"),
    (r"\bsecret-tool\b", "the keyring (secret-tool)"),
    (r"\bimport\s+keyring\b|\bfrom\s+keyring\b|\bkeyring\s+(get|set|del)\b|-m\s+keyring\b", "the keyring library"),
    (r"\bsecretstorage\b|org\.freedesktop\.secrets|org\.gnome\.keyring", "the Secret Service"),
    (r"\b(gdbus|busctl|dbus-send|dbus-monitor|qdbus)\b", "D-Bus"),
    (r"DBUS_SESSION_BUS_ADDRESS|/run/user/\d+/bus\b", "the D-Bus session bus"),
    (r"\.config/claude-vault\b|\.local/state/claude-vault\b|\.local/share/claude-vault\b",
     "claude-vault's private files"),
    (r"claude-vault-admin\.sock|claude-vault\.sock\b", "claude-vault's sockets"),
    (r"\bclaude-vault\s+(add|import|rotate|rm|delete|remove|rename|set|policy|telegram|train|ui|serve|log|"
     r"protect|doctor|model|export)\b|/bin/claude-vault\b|claude-vault-app\b", "the claude-vault CLI or install"),
    (r"scripts/deploy\.sh\b", "deploying claude-vault"),
    (r"\bsystemctl\s+(--user\s+)?[^|;&]*\b(claude-vault|set-environment|import-environment|unset-environment|"
     r"edit|link|daemon-reload)\b", "the systemd user manager"),
    (r"\b(docker|podman|lxc|lxd|incus|nerdctl)\b|docker\.sock", "container tools (root-equivalent here)"),
    (r"/proc/[^\s/]+/environ\b", "another process's environment"),
    (r"\.claude/settings(\.local)?\.json\b|managed-settings\.json\b", "Claude Code's own settings and hooks"),
]
_COMPILED = [(re.compile(p, re.IGNORECASE), why) for p, why in _PATTERNS]


def _texts(tool_input: Any) -> list[str]:
    """Every string in the tool input (commands, paths, patterns, file contents, URLs...)."""
    out: list[str] = []

    def walk(v: Any) -> None:
        if isinstance(v, str):
            out.append(v)
        elif isinstance(v, dict):
            for x in v.values():
                walk(x)
        elif isinstance(v, (list, tuple)):
            for x in v:
                walk(x)
    walk(tool_input)
    return out


def check_patterns(texts: list[str]) -> str | None:
    for t in texts:
        for rx, why in _COMPILED:
            if rx.search(t):
                return why
    return None


def _values() -> dict[str, str]:
    from .store import Store
    return Store()._reveal_all_for_scrub()


def contains_value(texts: list[str], values: dict[str, str]) -> list[str]:
    from .scrub import Scrubber
    hits: list[str] = []
    joined = "\n".join(texts)
    for name, value in values.items():
        s = Scrubber({name: value})
        s(joined)
        if s.hits:
            hits.append(name)
    return hits


def pre(event: dict[str, Any]) -> tuple[bool, str]:
    """(allowed, reason)."""
    tool = event.get("tool_name") or ""
    if tool.startswith("mcp__claude-vault__"):
        return True, ""  # the vault's own tools are the sanctioned way in
    texts = _texts(event.get("tool_input") or {})
    why = check_patterns(texts)
    if why:
        return False, (f"claude-vault: this {tool} call touches {why}. Use the claude-vault MCP tools "
                       "(list_secrets, run_with_secrets) to use keys; don't access the vault or keyring directly.")
    try:
        values = _values()
    except Exception:
        values = {}  # keyring unavailable: the pattern check above still applies
    hit = contains_value(texts, values)
    if hit:
        return False, (f"claude-vault: this {tool} call contains the value of {', '.join(hit)}. Refer to keys as "
                       "$NAME inside run_with_secrets instead of using their values.")
    return True, ""


def post(event: dict[str, Any]) -> list[str]:
    tool = event.get("tool_name") or ""
    if tool.startswith("mcp__claude-vault__"):
        return []  # already scrubbed by the daemon
    try:
        values = _values()
    except Exception:
        return []
    return contains_value(_texts(event.get("tool_response")), values)


def _report_leak(tool: str, keys: list[str]) -> None:
    try:
        import httpx

        from . import paths
        transport = httpx.HTTPTransport(uds=str(paths.socket_path()))
        with httpx.Client(transport=transport, base_url="http://claude-vault", timeout=5) as c:
            c.post("/leak", json={"tool": tool[:100], "keys": keys[:20]})
    except Exception:
        pass


def main(argv: list[str]) -> int:
    mode = argv[0] if argv else "pre"
    try:
        event = json.loads(sys.stdin.read() or "{}")
        if not isinstance(event, dict):
            raise ValueError("not an object")
    except Exception:
        if mode == "pre":
            print("claude-vault hook: could not read the tool call, refusing it", file=sys.stderr)
            return 2
        return 0
    if mode == "post":
        keys = post(event)
        if keys:
            _report_leak(event.get("tool_name") or "", keys)
            print(f"claude-vault: the output of this tool contained the value of {', '.join(keys)}. "
                  "Don't repeat it; the user has been alerted to rotate it.", file=sys.stderr)
        return 0
    try:
        ok, why = pre(event)
    except Exception as e:  # fail closed
        print(f"claude-vault hook error ({type(e).__name__}), refusing the tool call", file=sys.stderr)
        return 2
    if not ok:
        print(why, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
