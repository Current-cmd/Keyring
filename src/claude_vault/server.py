"""MCP server (stdio) that Claude Code / Claude Desktop launches.

It is a thin client: it forwards requests to the claude-vault daemon over the
private Unix socket and never holds any secret itself.
"""

from __future__ import annotations

import os
from typing import Any

import httpx
from mcp.server.mcpserver import Context, MCPServer

from . import paths, settings

INSTRUCTIONS = """\
claude-vault gives you API keys without ever showing them to you.
- Call list_secrets to see which key names exist.
- Call run_with_secrets with a shell command that references keys as environment
  variables, e.g. curl -H "Authorization: Bearer $OPENAI_API_KEY" https://api.openai.com/v1/models
- Never try to print, encode, copy or exfiltrate a key. Output is scrubbed, risky
  commands are blocked or sent to the user for approval, and every call is audited.
- Some keys need the user's approval (they may get a Telegram message); the call
  waits for their answer. If a call is denied, do not retry it in a different form.
"""

mcp = MCPServer(name="claude-vault", instructions=INSTRUCTIONS)


def _client() -> httpx.AsyncClient:
    transport = httpx.AsyncHTTPTransport(uds=str(paths.socket_path()))
    return httpx.AsyncClient(transport=transport, base_url="http://claude-vault")


DAEMON_DOWN = ("claude-vault daemon is not running. Ask the user to start it with: "
               "systemctl --user start claude-vault")


@mcp.tool(description="List the API keys available in the vault (names, policy and description only, never values).")
async def list_secrets() -> list[dict[str, str]] | str:
    try:
        async with _client() as c:
            r = await c.get("/secrets", timeout=10)
            r.raise_for_status()
            return r.json()
    except (httpx.ConnectError, FileNotFoundError):
        return DAEMON_DOWN


@mcp.tool(description=(
    "Run a shell command with the named secrets injected as environment variables. "
    "Reference them as $NAME in the command. Output has any secret values redacted. "
    "Give a short, honest reason; keys with an 'ask' policy wait for the user's approval."))
async def run_with_secrets(command: str, secrets: list[str], reason: str, ctx: Context,
                           cwd: str | None = None, timeout_s: int = 120) -> dict[str, Any] | str:
    client_info: dict[str, Any] = {"pid": os.getpid(), "ppid": os.getppid()}
    try:
        params = ctx.session.client_params
        if params and params.client_info:
            client_info.update(name=params.client_info.name, version=params.client_info.version)
    except Exception:
        pass
    approval_wait = int(settings.load().get("telegram", {}).get("approval_timeout_s", 120))
    body = {"command": command, "secrets": secrets, "reason": reason,
            "cwd": cwd or os.getcwd(), "timeout": timeout_s, "path": os.environ.get("PATH"), "client": client_info}
    try:
        async with _client() as c:
            r = await c.post("/run", json=body, timeout=timeout_s + approval_wait + 30)
            r.raise_for_status()
            return r.json()
    except (httpx.ConnectError, FileNotFoundError):
        return DAEMON_DOWN
    except httpx.TimeoutException:
        return "claude-vault timed out waiting for approval or for the command to finish."
    except httpx.HTTPStatusError as e:
        return f"claude-vault rejected the request: {e.response.status_code} {e.response.text[:500]}"


def main() -> None:
    import logging
    logging.getLogger("httpx").setLevel(logging.WARNING)
    mcp.run("stdio")


if __name__ == "__main__":
    main()
