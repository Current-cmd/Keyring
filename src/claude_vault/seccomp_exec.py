"""Exec shim: forbid creating AF_UNIX sockets, then exec the real command.

    python -I -m claude_vault.seccomp_exec -- /bin/bash -c '...'

Why: the session D-Bus (and so the GNOME keyring holding every other key), the systemd user manager, docker.sock and
the vault's own admin socket are all Unix sockets. An approved command for one key must not be able to reach them,
even with a hand-built DBUS_SESSION_BUS_ADDRESS. The filter is inherited by every child and can't be removed
(no_new_privs). It's a separate process because installing seccomp from `preexec_fn` in the threaded daemon is
unsafe.

Keys that genuinely need Unix sockets (ssh-agent for git over ssh) opt out with `allow_unix_sockets`.
"""

from __future__ import annotations

import ctypes
import os
import platform
import struct
import sys

PR_SET_NO_NEW_PRIVS = 38
PR_SET_SECCOMP = 22
SECCOMP_MODE_FILTER = 2
SECCOMP_RET_ALLOW = 0x7FFF0000
SECCOMP_RET_ERRNO = 0x00050000
EACCES = 13
AF_UNIX = 1

# arch -> (AUDIT_ARCH value, socket syscall number, has x32 ABI)
ARCHES = {
    "x86_64": (0xC000003E, 41, True),
    "aarch64": (0xC00000B7, 198, False),
}

_LD_W_ABS, _JEQ_K, _JGE_K, _RET_K = 0x20, 0x15, 0x35, 0x06


def _ins(code: int, jt: int, jf: int, k: int) -> bytes:
    return struct.pack("HBBI", code, jt, jf, k)


def build_filter(machine: str | None = None) -> bytes:
    machine = machine or platform.machine()
    if machine not in ARCHES:
        raise OSError(f"seccomp filter not available for {machine}")
    audit_arch, nr_socket, x32 = ARCHES[machine]
    deny = SECCOMP_RET_ERRNO | EACCES
    prog = [
        _ins(_LD_W_ABS, 0, 0, 4),                     # 0 A = arch
        _ins(_JEQ_K, 1, 0, audit_arch),               # 1 native arch? -> 3
        _ins(_RET_K, 0, 0, deny),                     # 2 other ABIs (i386 compat) refused outright
        _ins(_LD_W_ABS, 0, 0, 0),                     # 3 A = syscall nr
        _ins(_JGE_K, 0, 1, 0x40000000 if x32 else 0xFFFFFFFF),  # 4 x32 syscall? -> 5
        _ins(_RET_K, 0, 0, deny),                     # 5
        _ins(_JEQ_K, 0, 3, nr_socket),                # 6 socket()? -> 7, else -> 10
        _ins(_LD_W_ABS, 0, 0, 16),                    # 7 A = args[0] (domain, low 32 bits)
        _ins(_JEQ_K, 0, 1, AF_UNIX),                  # 8 AF_UNIX? -> 9, else -> 10
        _ins(_RET_K, 0, 0, deny),                     # 9
        _ins(_RET_K, 0, 0, SECCOMP_RET_ALLOW),        # 10
    ]
    return b"".join(prog)


def install(machine: str | None = None) -> None:
    code = build_filter(machine)
    libc = ctypes.CDLL(None, use_errno=True)
    libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
    if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "prctl(NO_NEW_PRIVS) failed")
    buf = ctypes.create_string_buffer(code, len(code))

    class SockFprog(ctypes.Structure):
        _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]

    fprog = SockFprog(len(code) // 8, ctypes.cast(buf, ctypes.c_void_p))
    if libc.prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ctypes.addressof(fprog), 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "prctl(SECCOMP) failed")


def main(argv: list[str]) -> int:
    if argv[:1] == ["--"]:
        argv = argv[1:]
    if not argv:
        print("usage: seccomp_exec -- PROGRAM [ARGS...]", file=sys.stderr)
        return 2
    try:
        install()
    except OSError as e:
        # fail closed: never run the command without the filter
        print(f"claude-vault: could not restrict the command ({e}); not running it", file=sys.stderr)
        return 126
    os.execv(argv[0], argv)
    return 127  # unreachable


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
