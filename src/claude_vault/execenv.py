"""What an approved command runs with: a minimal environment, a fixed PATH, and a known program.

Before this, commands inherited the daemon's whole environment (so DBUS_SESSION_BUS_ADDRESS let an approved
command for key A read key B from the keyring, and BASH_ENV/LD_PRELOAD set via `systemctl --user
set-environment` ran attacker code), and used the calling agent's PATH (so a fake `curl` in a folder the agent
controls ran instead of the real one). Now:

  * the child gets only BASE_VARS from the daemon, a fixed SAFE_PATH, the requested secrets, and any variables a
    key explicitly passes through (``env_passthrough``, e.g. SSH_AUTH_SOCK for git over ssh);
  * the program a command starts is resolved against SAFE_PATH and shown (absolute path, owner, hash if it isn't a
    root-owned system binary) on the approval card, in the audit log and in the "always allow" fingerprint.
"""

from __future__ import annotations

import hashlib
import os
import shlex
import shutil
import stat
from typing import Any

SAFE_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
BASE_VARS = ("HOME", "USER", "LOGNAME", "LANG", "LANGUAGE", "LC_ALL", "LC_CTYPE", "LC_MESSAGES", "TZ", "TERM",
             "XDG_RUNTIME_DIR", "TMPDIR")

# Variables that change how a shell, the loader or an interpreter behaves: never injected or passed through,
# and key names may not use them.
BLOCKED_EXACT = frozenset({
    "PATH", "HOME", "BASH_ENV", "ENV", "SHELLOPTS", "BASHOPTS", "PS4", "PROMPT_COMMAND", "GLOBIGNORE", "IFS",
    "CDPATH", "NODE_OPTIONS", "NODE_PATH", "PERL5OPT", "PERL5LIB", "PERLLIB", "RUBYOPT", "RUBYLIB", "GCONV_PATH",
    "DBUS_SESSION_BUS_ADDRESS", "GIT_EXEC_PATH", "GIT_SSH", "GIT_SSH_COMMAND", "GIT_ASKPASS", "SSH_ASKPASS",
    "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM", "CURL_HOME", "WGETRC", "HOSTALIASES", "RESOLV_HOST_CONF",
})
BLOCKED_PREFIXES = ("LD_", "PYTHON", "BASH_FUNC_", "DYLD_", "CLAUDE_VAULT_")

BUILTINS = frozenset({"cd", "echo", "printf", "test", "[", "true", "false", ":", "export", "eval", "exec", "source",
                      ".", "read", "set", "unset", "type", "command", "builtin", "let", "declare", "local"})


def blocked_name(name: str) -> bool:
    return name in BLOCKED_EXACT or name.startswith(BLOCKED_PREFIXES)


def build_env(secrets: dict[str, str], passthrough: list[str] | tuple[str, ...] = (),
              source: dict[str, str] | None = None) -> dict[str, str]:
    src = os.environ if source is None else source
    env = {k: src[k] for k in BASE_VARS if k in src}
    for k in passthrough:
        if not blocked_name(k) and k in src:
            env[k] = src[k]
    env["PATH"] = SAFE_PATH
    env.update(secrets)
    return env


def _root_owned(path: str) -> bool:
    """True if `path` and every directory above it are owned by root and not writable by group/others."""
    try:
        p = os.path.realpath(path)
        while True:
            st = os.stat(p)
            if st.st_uid != 0 or st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                # sticky world-writable dirs (/tmp) don't count as safe either
                return False
            parent = os.path.dirname(p)
            if parent == p:
                return True
            p = parent
    except OSError:
        return False


def _sha256(path: str) -> str | None:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def resolve_program(command: str, cwd: str | None) -> dict[str, Any]:
    """The program the command starts, as bash would find it with SAFE_PATH.

    Returns {"name", "path", "root_owned", "sha256"}; path is None if it can't be determined (complex shell,
    unknown program) and "builtin" for shell builtins."""
    out: dict[str, Any] = {"name": None, "path": None, "root_owned": False, "sha256": None}
    try:
        words = shlex.split(command, comments=False, posix=True)
    except ValueError:
        return out
    while words and "=" in words[0] and not words[0].startswith(("=", "/")) \
            and words[0].split("=", 1)[0].replace("_", "a").isalnum():
        words = words[1:]  # leading VAR=value assignments
    if not words:
        return out
    first = words[0]
    out["name"] = first
    if first in BUILTINS:
        out["path"] = "builtin"
        out["root_owned"] = True
        return out
    if "/" in first:
        cand = first if os.path.isabs(first) else os.path.join(cwd or os.getcwd(), first)
        if not (os.path.isfile(cand) and os.access(cand, os.X_OK)):
            return out
        path = os.path.realpath(cand)
    else:
        found = shutil.which(first, path=SAFE_PATH)
        if not found:
            return out
        path = os.path.realpath(found)
    out["path"] = path
    out["root_owned"] = _root_owned(path)
    if not out["root_owned"]:
        out["sha256"] = _sha256(path)
    return out


def describe_program(prog: dict[str, Any] | None) -> str:
    if not prog or not prog.get("path"):
        return "unknown (not found on the system PATH, or a complex shell command)"
    if prog["path"] == "builtin":
        return f"shell builtin {prog['name']}"
    if prog.get("root_owned"):
        return prog["path"]
    sha = (prog.get("sha256") or "?")[:16]
    return f"{prog['path']} ⚠️ not a system program (you or another program can change it), sha256 {sha}…"
