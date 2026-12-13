"""End to end: MCP tool function -> Unix socket -> daemon API -> vault -> subprocess."""

import asyncio
import json
import os
import stat

import uvicorn

from claude_vault import paths, server
from claude_vault.audit import AuditLog
from claude_vault.daemon import build_api, make_unix_socket
from claude_vault.service import Vault
from claude_vault.store import Store

SECRET = "ghp_ExampleSecretValue1234567890"


class _Ctx:
    class session:
        client_params = None


async def _with_daemon(vault, fn):
    listener = make_unix_socket(paths.socket_path())
    srv = uvicorn.Server(uvicorn.Config(build_api(vault), log_level="error"))
    task = asyncio.create_task(srv.serve(sockets=[listener]))
    for _ in range(100):
        if srv.started:
            break
        await asyncio.sleep(0.02)
    try:
        return await fn()
    finally:
        srv.should_exit = True
        await task


def test_mcp_roundtrip_through_socket(tmp_path):
    Store().add("GH_TOKEN", SECRET, policy="ask", description="GitHub dev token")

    class Yes:
        async def ask(self, req, rule, model):
            return "approve"
    vault = Vault(human=Yes())

    async def go():
        assert stat.S_IMODE(os.stat(paths.socket_path()).st_mode) & 0o077 == 0  # owner-only
        listed = await server.list_secrets()
        assert listed == [{"name": "GH_TOKEN", "policy": "ask", "description": "GitHub dev token"}]
        res = await server.run_with_secrets(
            command='./leak.sh', secrets=["GH_TOKEN"],
            reason="test", ctx=_Ctx(), cwd=str(tmp_path))
        return res

    (tmp_path / "leak.sh").write_text('#!/bin/bash\necho "token is set"\necho "oops $GH_TOKEN"\n')
    (tmp_path / "leak.sh").chmod(0o700)
    res = asyncio.run(_with_daemon(vault, go))
    assert res["ok"] and res["exit_code"] == 0
    assert "token is set" in res["stdout"]
    assert SECRET not in json.dumps(res) and "[REDACTED:GH_TOKEN]" in res["stdout"]
    e = AuditLog().tail(1)[0]
    assert e["approved"] and e["decided_by"] == "human" and e["cwd"] == str(tmp_path)
    assert e["program"] == str(tmp_path / "leak.sh") and e["program_sha256"]
    assert SECRET not in json.dumps(e)


def test_mcp_reports_daemon_down():
    out = asyncio.run(server.list_secrets())
    assert isinstance(out, str) and "not running" in out


def test_ask_key_without_approver_is_denied(tmp_path):
    Store().add("PROD_KEY", "prod-secret-value-xyz", policy="ask")

    async def go():
        return await server.run_with_secrets(command="true", secrets=["PROD_KEY"], reason="x",
                                             ctx=_Ctx(), cwd=str(tmp_path))
    res = asyncio.run(_with_daemon(Vault(), go))
    assert res["ok"] is False and res["decided_by"] == "none"
