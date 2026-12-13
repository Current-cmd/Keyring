"""`claude-vault` command line.

Values are only ever read from a hidden prompt (or a file you name for import);
they are never accepted as command-line arguments, so they don't land in shell
history or `ps` output. There is intentionally no command that prints a value.
"""

from __future__ import annotations

import argparse
import getpass
import json
import sys
from pathlib import Path

from .audit import AuditLog
from .store import POLICIES, Store, VaultError, parse_dotenv


def _prompt_value(name: str) -> str:
    if not sys.stdin.isatty():
        raise VaultError("values can only be entered interactively (run this in your own terminal)")
    v1 = getpass.getpass(f"Value for {name} (hidden): ")
    v2 = getpass.getpass("Repeat: ")
    if v1 != v2:
        raise VaultError("values did not match")
    if not v1:
        raise VaultError("empty value")
    return v1


def _admin(action: str, name: str, **extra) -> None:
    AuditLog().append({"event": "admin", "action": action, "key": name, "via": "cli", **extra})


def cmd_add(a):
    v = _prompt_value(a.name)
    m = Store().add(a.name, v, policy=a.policy, description=a.description or "", allow_cmd=a.allow_cmd or "")
    _admin("add", m.name, policy=m.policy)
    print(f"added {m.name} (policy: {m.policy})")


def cmd_rotate(a):
    v = _prompt_value(a.name)
    Store().rotate(a.name, v)
    _admin("rotate", a.name)
    print(f"rotated {a.name}")


def cmd_list(a):
    keys = Store().list()
    if a.json:
        print(json.dumps([{"name": m.name, "policy": m.policy, "description": m.description,
                           "allow_cmd": m.allow_cmd, "updated": m.updated} for m in keys], indent=1))
        return
    if not keys:
        print("no keys yet - add one with: claude-vault add NAME")
        return
    w = max(len(m.name) for m in keys)
    for m in keys:
        extra = f"  allow_cmd={m.allow_cmd}" if m.allow_cmd else ""
        print(f"{m.name:<{w}}  {m.policy:<5}  {m.description}{extra}")


def cmd_policy(a):
    m = Store().update(a.name, policy=a.policy, allow_cmd=a.allow_cmd, description=a.description)
    _admin("policy", m.name, policy=m.policy, allow_cmd=m.allow_cmd)
    print(f"{m.name}: policy={m.policy}" + (f" allow_cmd={m.allow_cmd}" if m.allow_cmd else ""))


def cmd_rename(a):
    Store().rename(a.old, a.new)
    _admin("rename", a.new, old=a.old)
    print(f"renamed {a.old} -> {a.new}")


def cmd_rm(a):
    if not a.yes:
        if not sys.stdin.isatty():
            raise VaultError("pass --yes to delete non-interactively")
        if input(f"Delete {a.name} permanently? [y/N] ").strip().lower() != "y":
            print("cancelled")
            return
    Store().delete(a.name)
    _admin("delete", a.name)
    print(f"deleted {a.name}")


def cmd_import(a):
    p = Path(a.file)
    pairs = parse_dotenv(p.read_text())
    s = Store()
    added, skipped = [], []
    for k, v in pairs.items():
        try:
            s.add(k, v, policy=a.policy)
            _admin("add", k, policy=a.policy, source="import")
            added.append(k)
        except VaultError as e:
            skipped.append(f"{k} ({e})")
    print(f"imported {len(added)}: {', '.join(added) or '-'}")
    if skipped:
        print(f"skipped {len(skipped)}: {', '.join(skipped)}")
    if added and sys.stdin.isatty():
        ans = input(f"Overwrite and delete {p} now so the plaintext copy is gone? [y/N] ").strip().lower()
        if ans == "y":
            size = p.stat().st_size
            with open(p, "r+b") as f:
                f.write(b"\0" * size)
                f.flush()
            p.unlink()
            print(f"{p} wiped and deleted")


def cmd_log(a):
    log = AuditLog()
    if a.verify:
        ok, line, msg = log.verify()
        print(("OK: " if ok else "TAMPERED: ") + msg)
        sys.exit(0 if ok else 2)
    for e in log.tail(a.tail, key=None):
        if e.get("event") == "run":
            mark = "✔" if e.get("approved") else "✘"
            print(f"{e['ts']}  {mark} {e.get('decided_by'):<10} {','.join(e.get('secrets', [])):<24} "
                  f"{(e.get('command') or '')[:70]}")
        else:
            print(f"{e['ts']}  · {e.get('action', e.get('event')):<10} {e.get('key', '')}")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="claude-vault", description=__doc__.split("\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("add", help="add a key (value read from a hidden prompt)")
    s.add_argument("name")
    s.add_argument("--policy", choices=POLICIES, default="ask")
    s.add_argument("--description", "-d")
    s.add_argument("--allow-cmd", help="regex the command must match to use this key")
    s.set_defaults(fn=cmd_add)

    s = sub.add_parser("rotate", help="replace a key's value")
    s.add_argument("name")
    s.set_defaults(fn=cmd_rotate)

    s = sub.add_parser("list", help="list key names and policies (never values)")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_list)

    s = sub.add_parser("policy", help="change a key's policy / allowlist / description")
    s.add_argument("name")
    s.add_argument("policy", choices=POLICIES)
    s.add_argument("--allow-cmd")
    s.add_argument("--description", "-d")
    s.set_defaults(fn=cmd_policy)

    s = sub.add_parser("rename")
    s.add_argument("old")
    s.add_argument("new")
    s.set_defaults(fn=cmd_rename)

    s = sub.add_parser("rm", help="delete a key")
    s.add_argument("name")
    s.add_argument("--yes", action="store_true")
    s.set_defaults(fn=cmd_rm)

    s = sub.add_parser("import", help="import a .env file into the vault")
    s.add_argument("file")
    s.add_argument("--policy", choices=POLICIES, default="ask")
    s.set_defaults(fn=cmd_import)

    s = sub.add_parser("log", help="show the audit log")
    s.add_argument("--tail", type=int, default=30)
    s.add_argument("--verify", action="store_true", help="check the hash chain for tampering")
    s.set_defaults(fn=cmd_log)

    # later steps register: serve, ui, telegram, train
    try:
        from . import cli_extra  # noqa: F401
        cli_extra.register(sub)
    except ImportError:
        pass
    return p


def main(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)
    try:
        args.fn(args)
    except VaultError as e:
        print(f"error: {e}", file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        sys.exit(130)


if __name__ == "__main__":
    main()
