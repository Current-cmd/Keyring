"""Tiny JSON-over-HTTP client for the daemon's admin Unix socket (stdlib only).
Values are only ever sent, never received; nothing here logs request bodies."""

from __future__ import annotations

import http.client
import json
import os
import socket


class Offline(Exception):
    """The daemon isn't running (or the admin socket isn't there)."""


class ApiError(Exception):
    def __init__(self, status: int, message: str, data: dict | None = None) -> None:
        super().__init__(message)
        self.status, self.data = status, data or {}

    @property
    def needs_code(self) -> bool:
        return self.status == 428


def socket_path() -> str:
    return os.path.join(os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid()}", "claude-vault-admin.sock")


class _Conn(http.client.HTTPConnection):
    def __init__(self, path: str, timeout: float) -> None:
        super().__init__("keyring", timeout=timeout)
        self._path = path

    def connect(self) -> None:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        s.connect(self._path)
        self.sock = s


class Api:
    def call(self, method: str, path: str, body: dict | None = None, timeout: float = 15):
        conn = _Conn(socket_path(), timeout)
        try:
            payload = json.dumps(body).encode() if body is not None else None
            headers = {"Content-Type": "application/json"} if payload is not None else {}
            conn.request(method, path, body=payload, headers=headers)
            resp = conn.getresponse()
            raw = resp.read()
        except (FileNotFoundError, ConnectionRefusedError, ConnectionResetError, BrokenPipeError) as e:
            raise Offline(str(e)) from None
        except OSError as e:
            raise Offline(str(e)) from None
        finally:
            conn.close()
        try:
            data = json.loads(raw) if raw else {}
        except ValueError:
            data = {}
        if resp.status >= 400:
            msg = data.get("error") if isinstance(data, dict) else None
            raise ApiError(resp.status, msg or f"request failed ({resp.status})", data if isinstance(data, dict) else {})
        return data

    def get(self, path, **kw):
        return self.call("GET", path, **kw)

    def post(self, path, body=None, **kw):
        return self.call("POST", path, body if body is not None else {}, **kw)

    def patch(self, path, body, **kw):
        return self.call("PATCH", path, body, **kw)

    def delete(self, path, **kw):
        return self.call("DELETE", path, **kw)
