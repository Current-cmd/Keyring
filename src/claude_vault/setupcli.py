"""`claude-vault protect ...` and `claude-vault doctor`.

protect install        in ~/.claude/settings.json (idempotent, keeps a .bak): turn on Claude Code's Bash sandbox so
                       it fails closed and can't be escaped (on Linux it then blocks every Unix socket: D-Bus/keyring,
                       systemd, docker.sock), hide the vault's and keyring's files, and add the claude_vault.hook
                       PreToolUse/PostToolUse hooks.
protect print-managed  the same block for the root-owned managed settings file, which Claude can't edit; the
                       stronger place for it.
doctor         checks the things the vault's protection depends on and only says "protected" if all of them hold.
"""

from __future__ import annotations

import grp
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

USER_SETTINGS = Path.home() / ".claude" / "settings.json"
MANAGED_SETTINGS = Path("/etc/claude-code/managed-settings.json")
MARK = "claude_vault.hook"

VAULT_DENY_RULES = [
    "Read(~/.config/claude-vault/**)", "Edit(~/.config/claude-vault/**)",
    "Read(~/.local/state/claude-vault/**)", "Edit(~/.local/state/claude-vault/**)",
    "Read(~/.local/share/claude-vault/**)", "Edit(~/.local/share/claude-vault/**)",
    "Read(~/.local/share/claude-vault-app/**)", "Edit(~/.local/share/claude-vault-app/**)",
    "Read(~/.local/share/keyrings/**)", "Edit(~/.local/share/keyrings/**)",
]


def _hook_cmd(mode: str) -> str:
    return f"{sys.executable} -I -m {MARK} {mode}"


def _private_dirs() -> list[str]:
    h = Path.home()
    return [str(h / p) for p in (".config/claude-vault", ".local/state/claude-vault", ".local/share/claude-vault",
                                 ".local/share/claude-vault-app", ".local/share/keyrings")]


def sandbox_block() -> dict[str, Any]:
    return {"enabled": True, "failIfUnavailable": True, "allowUnsandboxedCommands": False,
            "filesystem": {"denyRead": _private_dirs(), "denyWrite": _private_dirs()}}


def hook_block() -> dict[str, Any]:
    return {
        "PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": _hook_cmd("pre"), "timeout": 20}]}],
        "PostToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": _hook_cmd("post"), "timeout": 20}]}],
    }


def _load(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    return json.loads(path.read_text() or "{}")


def _strip_ours(settings: dict[str, Any]) -> dict[str, Any]:
    hooks = settings.get("hooks") or {}
    for event in ("PreToolUse", "PostToolUse"):
        groups = []
        for g in hooks.get(event, []) or []:
            inner = [h for h in g.get("hooks", []) if MARK not in str(h.get("command", ""))]
            if inner:
                groups.append({**g, "hooks": inner})
        if groups:
            hooks[event] = groups
        else:
            hooks.pop(event, None)
    if hooks:
        settings["hooks"] = hooks
    else:
        settings.pop("hooks", None)
    return settings


def _write(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        shutil.copy2(path, path.with_suffix(path.suffix + ".bak"))
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n")
    os.replace(tmp, path)


def cmd_hook(a) -> None:
    if a.action == "print-managed":
        print(json.dumps({"sandbox": sandbox_block(), "hooks": hook_block(),
                          "permissions": {"deny": VAULT_DENY_RULES}}, indent=2))
        print(f"\n# merge this into {MANAGED_SETTINGS} (root-owned) with sudo; Claude can't change that file.",
              file=sys.stderr)
        return
    settings = _strip_ours(_load(USER_SETTINGS))
    if a.action == "install":
        hooks = settings.setdefault("hooks", {})
        for event, groups in hook_block().items():
            hooks.setdefault(event, []).extend(groups)
        deny = settings.setdefault("permissions", {}).setdefault("deny", [])
        for r in VAULT_DENY_RULES:
            if r not in deny:
                deny.append(r)
        sb = settings.setdefault("sandbox", {})
        want = sandbox_block()
        sb.update({k: v for k, v in want.items() if k != "filesystem"})
        fs = sb.setdefault("filesystem", {})
        for k in ("denyRead", "denyWrite"):
            fs[k] = sorted(set(fs.get(k, [])) | set(want["filesystem"][k]))
        _write(USER_SETTINGS, settings)
        print(f"turned on the Bash sandbox and installed claude-vault's hooks and deny rules in {USER_SETTINGS} "
              "(backup: .bak). Start a new Claude Code session for it to take effect, then run `claude-vault doctor`.")
    else:
        _write(USER_SETTINGS, settings)
        print(f"removed claude-vault hooks from {USER_SETTINGS} (sandbox and deny rules left as they are)")


# ---- doctor ------------------------------------------------------------------------------------------

def _settings_layers() -> list[dict[str, Any]]:
    out = []
    for p in (MANAGED_SETTINGS, USER_SETTINGS):
        try:
            out.append(_load(p))
        except (OSError, ValueError):
            out.append({})
    return out


def _check_sandbox(layers) -> tuple[bool, str]:
    sb = next((l.get("sandbox") for l in layers if isinstance(l.get("sandbox"), dict)), None) or {}
    if not sb.get("enabled"):
        return False, "Claude Code's Bash sandbox is off (sandbox.enabled)"
    if sb.get("allowUnsandboxedCommands", True):
        return False, "Claude may run commands outside the sandbox (set sandbox.allowUnsandboxedCommands: false)"
    if not sb.get("failIfUnavailable"):
        return False, ("if the sandbox can't start, Claude Code silently runs commands unsandboxed "
                       "(set sandbox.failIfUnavailable: true)")
    if (sb.get("network") or {}).get("allowAllUnixSockets"):
        return False, "sandbox.network.allowAllUnixSockets is on: D-Bus (the keyring) and docker.sock are reachable"
    if sb.get("excludedCommands"):
        return False, f"these commands run outside the sandbox: {sb['excludedCommands']}"
    return True, "Bash sandbox on, fails closed, no escape hatches, Unix sockets blocked"


def _check_deny(layers) -> tuple[bool, str]:
    deny = {r for l in layers for r in ((l.get("permissions") or {}).get("deny") or [])}
    missing = [r for r in VAULT_DENY_RULES if r.startswith("Read(") and r not in deny]
    return (not missing, "deny rules hide the vault and keyring files" if not missing
            else f"missing deny rules: {', '.join(missing)}")


def _check_hooks(layers) -> tuple[bool, str]:
    pre = any(MARK in json.dumps((l.get("hooks") or {}).get("PreToolUse", [])) for l in layers)
    where = "managed settings" if MARK in json.dumps(layers[0].get("hooks", {})) else "user settings"
    return pre, (f"PreToolUse hook installed ({where})" if pre else "hook not installed (claude-vault hook install)")


def _check_install() -> tuple[bool, str]:
    try:
        unit = subprocess.run(["systemctl", "--user", "cat", "claude-vault"], capture_output=True, text=True,
                              timeout=10).stdout
    except (OSError, subprocess.TimeoutExpired):
        return False, "couldn't read the systemd unit"
    exec_line = next((l for l in unit.splitlines() if l.startswith("ExecStart=")), "")
    if "Developer/claude-vault/.venv" in exec_line or not exec_line:
        return False, "the daemon runs from the repo's editable venv (run scripts/deploy.sh)"
    venv = Path(exec_line.split("=", 1)[1].split()[0].replace("%h", str(Path.home()))).parent.parent
    if list(venv.glob("lib/python*/site-packages/_editable_impl_claude_vault*.pth")):
        return False, f"the daemon's install in {venv} is editable"
    if "BASH_ENV" not in unit or "LD_PRELOAD" not in unit:
        return False, "the unit doesn't strip injectable variables (UnsetEnvironment)"
    return True, f"daemon runs from a non-editable install ({venv})"


def _check_groups() -> tuple[bool, str]:
    names = set()
    for gid in os.getgroups():
        try:
            names.add(grp.getgrgid(gid).gr_name)
        except KeyError:
            pass
    risky = sorted(names & {"docker", "lxd", "incus"})
    if risky:
        return False, (f"you're in {', '.join(risky)} (root-equivalent): only safe while the sandbox blocks "
                       "their sockets")
    return True, "not in docker/lxd"


def _check_telegram() -> tuple[bool, str]:
    from . import settings
    t = settings.load().get("telegram", {})
    return bool(t.get("chat_id")), ("Telegram approvals set up" if t.get("chat_id")
                                    else "Telegram not set up: nothing can be approved")


def cmd_doctor(a) -> None:
    layers = _settings_layers()
    checks = [("sandbox", _check_sandbox(layers), True), ("deny rules", _check_deny(layers), True),
              ("install", _check_install(), True), ("hook", _check_hooks(layers), False),
              ("telegram", _check_telegram(), False), ("groups", _check_groups(), False)]
    critical_ok = True
    for name, (ok, msg), critical in checks:
        mark = "✓" if ok else ("✗" if critical else "!")
        print(f" {mark} {name:<10} {msg}")
        critical_ok &= ok or not critical
    print()
    if critical_ok:
        print("protected: Claude can use keys only through the vault (checks above), as long as it runs in "
              "Claude Code with these settings.")
    else:
        print("NOT protected against a misbehaving agent: fix the ✗ items. Until then the vault only guards "
              "against accidental exposure.")
        sys.exit(1)


def register_cli(sub) -> None:
    h = sub.add_parser("protect", help="turn on Claude Code's sandbox + the hooks and deny rules that guard the vault")
    h.add_argument("action", choices=["install", "uninstall", "print-managed"])
    h.set_defaults(fn=cmd_hook)
    d = sub.add_parser("doctor", help="check that the vault's protections are in place")
    d.set_defaults(fn=cmd_doctor)
