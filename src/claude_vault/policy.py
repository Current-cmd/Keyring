"""Deterministic rules. They always run first and the model can never override them.

Security model (after red-team review):
  A secret lives in an environment variable, so a shell can always launder it
  (copy it to another variable, slice it, reverse it, ...). No denylist of
  "dangerous" patterns can win against a malicious agent. So:

  * `allow` keys run automatically ONLY when
      1. the command is a single *simple* command - no ; | & && || `...` $(...)
         <(...) redirects, newlines, or ${...} expansions beyond ${NAME}, and
      2. every $reference in it is one of the requested key names, written
         plainly as $NAME or ${NAME}, and
      3. it fully matches that key's `allow_cmd` pattern (required for auto-run).
    Anything else needs a human (or a trusted model for `ask` keys).
  * The danger patterns below are kept as an extra warning signal (they force a
    human and block "always allow" / model approval), not as the boundary.

Outcome:
  deny   - refused (a key is set to deny, or the command breaks a key's allowlist)
  ask    - needs the model and/or a human
  allow  - auto-run (allow-policy keys, simple command, matches every allow_cmd)
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from typing import Any

from .store import KeyMeta

# ---- extra warning signals (not a security boundary) -----------------------
_DANGER_TEMPLATES: list[tuple[str, str]] = [
    (r"(^|[;&|(`]\s*|\bbash\s+-c\s+['\"]?|\bsh\s+-c\s+['\"]?)(printenv|env|set|export\s+-p|declare\s+-[pxa]*p|typeset\s+-p|compgen\s+-[ev])\b",
     "dumps the environment"),
    (r"\bprintenv\b|\bcompgen\s+-[ev]\b|\bdeclare\s+-[a-z]*p\b", "dumps the environment"),
    (r"/proc/[^\s/]+/environ", "reads a process environment"),
    (r"\b(echo|printf|cat\s+<<<)\b[^|;&]*{V}", "prints a secret"),
    (r"\|\s*(base64|base32|basenc|xxd|od|hexdump|rev|tr|sed|awk|cut|fold|openssl|gzip|bzip2|xz|zstd|tee|iconv)\b",
     "pipes output through a transform"),
    (r"\b(base64|base32|basenc|xxd|od|hexdump|rev)\b[^|;&]*{V}", "encodes or transforms a secret"),
    (r"{V}[^|;&]*>>?\s*[^&\s]", "writes a secret to a file"),
    (r"\b(nc|ncat|netcat|socat|telnet)\b", "opens a raw network connection"),
    (r"/dev/(tcp|udp)/", "opens a raw network connection"),
    (r"\b(curl|wget|http|httpie|xh)\b[^|;&]*(-d|--data[\w-]*|-F|--form|-T|--upload-file|--post-data|--body-data|--json)\b[^|;&]*{V}",
     "sends a secret in a request body"),
    (r"\b(curl|wget)\b[^|;&]*https?://[^\s'\"]*{V}", "puts a secret in a URL"),
    (r"\b(scp|rsync|ftp|sftp)\b", "copies data to another machine"),
    (r"\bssh\b[^|;&]*{V}", "sends a secret over ssh"),
    (r"(^|[;&|(`]\s*)(eval|source|exec|\.)\s", "evaluates dynamic code"),
    (r"\$\{?!", "uses indirect variable expansion"),
    (r"\b[A-Za-z_][A-Za-z0-9_]*=[\"']?{V}", "copies a secret into another variable"),
    (r"\$\{[A-Za-z_][A-Za-z0-9_]*[:#%/^,@]", "slices or rewrites a variable"),
    (r"\b(python[\d.]*|node|deno|bun|perl|ruby|php|awk|gawk|mawk|lua)\b.*(environ|getenv|process\.env|ENV\b|Deno\.env|%ENV|\$ENV)",
     "reads the environment from a script"),
]

# Shell syntax that makes a command non-simple.
# ; & | ` < > newlines, $(...), ${...} with anything but a name, ${!..}, ANSI-C $'..' / locale $"..", backslashes
_COMPLEX = re.compile(r"[;&|`<>\n\r\\]|\$\(|\$\{[^}]*[^A-Za-z0-9_}][^}]*\}|\$\{!|\$'|\$\"")
_VAR_REF = re.compile(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?")
_SPECIAL_VAR = re.compile(r"\$[0-9#?@*$!-]")


@dataclass
class RuleResult:
    decision: str  # allow | ask | deny
    reasons: list[str] = field(default_factory=list)
    danger: bool = False


def _var_alternation(names: list[str]) -> str:
    refs = [rf"\$\{{?{re.escape(n)}\b\}}?" for n in names]
    return "(?:" + "|".join(refs) + ")" if refs else "(?!x)x"


def danger_reasons(command: str, names: list[str]) -> list[str]:
    alt = _var_alternation(names)
    reasons: list[str] = []
    for tmpl, why in _DANGER_TEMPLATES:
        if re.search(tmpl.replace("{V}", alt), command, flags=re.IGNORECASE) and why not in reasons:
            reasons.append(why)
    return reasons


def _scan(command: str) -> tuple[list[str], list[str]]:
    """Quote-aware scan. Returns (problems, expanded variable names).

    Outside quotes: no ; & | < > ` \\ newline, $( $' $" or ${...} beyond ${NAME}.
    Inside "...": no ` \\ $( or complex ${...} (operators like & are just text).
    Inside '...': nothing expands; only newlines are refused.
    Unbalanced quotes are refused."""
    problems: set[str] = set()
    refs: list[str] = []
    i, n, state = 0, len(command), None  # state: None | "'" | '"'
    while i < n:
        c = command[i]
        if c in "\n\r":
            problems.add("contains a newline")
        if state == "'":
            if c == "'":
                state = None
            i += 1
            continue
        if c == "\\":
            problems.add("uses backslash escapes")
        elif c == "`":
            problems.add("uses backticks")
        elif c == "$":
            m = re.match(r"\$(\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))", command[i:])
            if m:
                refs.append(m.group(2) or m.group(3))
                i += len(m.group(0))
                continue
            problems.add("uses $(...), ${...} expansions, $'...' or special variables")
        elif state is None:
            if c in ";&|<>":
                problems.add("uses shell operators (; & | or redirects)")
            elif c in "'\"":
                state = c
        elif state == '"' and c == '"':
            state = None
        i += 1
    if state is not None:
        problems.add("has unbalanced quotes")
    return sorted(problems), refs


def hidden_chars(text: str) -> bool:
    """Control or invisible format characters (bidi overrides, zero-width...) that can make the command a human
    sees differ from the one that runs."""
    return any(unicodedata.category(c) in ("Cc", "Cf") and c not in "\n\t" for c in text)


def simple_command_problems(command: str, names: list[str]) -> list[str]:
    """Why a command is NOT a simple command safe to auto-run (empty list = simple)."""
    stripped = command.strip()
    if not stripped:
        return ["empty command"]
    problems, refs = _scan(stripped)
    if hidden_chars(stripped):
        problems.append("contains control or invisible characters")
    others = sorted(set(refs) - set(names))
    if others:
        problems.append(f"references other variables: {', '.join('$' + o for o in others)}")
    return problems


def split_simple(command: str, values: dict[str, str]) -> list[str]:
    """Split a command that passed simple_command_problems into argv the way bash would, expanding only
    $NAME / ${NAME} outside single quotes. Used to run auto-allowed commands without a shell."""
    words: list[str] = []
    cur: list[str] = []
    have = False  # current word started (so '' gives an empty argument)
    i, n, state = 0, len(command), None
    while i < n:
        c = command[i]
        if state == "'":
            if c == "'":
                state = None
            else:
                cur.append(c)
            i += 1
            continue
        if c == "$":
            m = re.match(r"\$(\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))", command[i:])
            if not m or (m.group(2) or m.group(3)) not in values:
                raise ValueError("unexpected expansion in a simple command")
            cur.append(values[m.group(2) or m.group(3)])
            have = True
            i += len(m.group(0))
            continue
        if state is None:
            if c in " \t":
                if have:
                    words.append("".join(cur))
                    cur, have = [], False
            elif c in "'\"":
                state, have = c, True
            else:
                cur.append(c)
                have = True
        elif state == '"':
            if c == '"':
                state = None
            else:
                cur.append(c)
        i += 1
    if state is not None:
        raise ValueError("unbalanced quotes")
    if have:
        words.append("".join(cur))
    return words


def evaluate(command: str, metas: list[KeyMeta], program: dict[str, Any] | None = None) -> RuleResult:
    if not metas:
        return RuleResult("deny", ["no secrets requested"])
    for m in metas:
        if m.policy == "deny":
            return RuleResult("deny", [f"{m.name} is set to deny"])

    names = [m.name for m in metas]
    danger = danger_reasons(command, names)
    simple_problems = simple_command_problems(command, names)

    # an allowlist is satisfied only by a simple command that FULLY matches it (any policy)
    from .allowlist import problems as pattern_problems
    for m in metas:
        if m.allow_cmd and pattern_problems(m.allow_cmd):
            return RuleResult("deny", [f"{m.name}'s command allowlist is unsafe; fix it in the UI"])
        if m.allow_cmd:
            if simple_problems:
                return RuleResult("deny", [f"{m.name} has a command allowlist, and this isn't a simple command: "
                                           + "; ".join(simple_problems)])
            if not re.fullmatch(m.allow_cmd, command.strip()):
                return RuleResult("deny", [f"command doesn't match {m.name}'s allowlist ({m.allow_cmd})"])

    if danger:
        return RuleResult("ask", [f"looks risky: {r}" for r in danger], danger=True)

    if all(m.policy == "allow" for m in metas):
        if simple_problems:
            return RuleResult("ask", ["not a simple command, so it can't run automatically: " + "; ".join(simple_problems)])
        missing = [m.name for m in metas if not m.allow_cmd]
        if missing:
            return RuleResult("ask", [f"{', '.join(missing)} has no command allowlist, so it can't run automatically"])
        if program is not None and not (program.get("path") and program["path"] != "builtin"
                                        and program.get("root_owned")):
            where = program.get("path") or "an unknown program"
            return RuleResult("ask", [f"runs {where}, which isn't a root-owned system program, so it can't run "
                                      "automatically"])
        return RuleResult("allow", ["simple command matching every key's allowlist"])

    asks = [m.name for m in metas if m.policy == "ask"]
    return RuleResult("ask", [f"needs approval for {', '.join(asks)}"])
