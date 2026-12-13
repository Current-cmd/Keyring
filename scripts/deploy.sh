#!/bin/sh
# Deploy claude-vault from this checkout into a NON-editable venv outside the repo, then restart the daemon.
#
# Why: with an editable install the running daemon executes the repo's src/ directly, so anything that can write
# to the repo (including a coding agent) could change the daemon's code. After this, editing src/ does nothing
# until you run this script yourself. Run it from your own terminal, not from Claude.
set -eu

REPO="$(cd "$(dirname "$0")/.." && pwd)"
APP_DIR="${CLAUDE_VAULT_APP_DIR:-$HOME/.local/share/claude-vault-app}"
VENV="$APP_DIR/venv"

if [ -n "$(git -C "$REPO" status --porcelain)" ]; then
    echo "error: uncommitted changes in $REPO; commit (and review) them before deploying" >&2
    exit 1
fi

echo "deploying $(git -C "$REPO" rev-parse --short HEAD) into $VENV"
mkdir -p "$APP_DIR"
chmod 700 "$APP_DIR"
# --no-editable builds a wheel from src/ and copies it in. UV_LINK_MODE=copy: by default uv hard-links files from
# its cache, so anything that can write to ~/.cache/uv could change the installed daemon.
(cd "$REPO" && env -u PYTHONPATH UV_LINK_MODE=copy UV_PROJECT_ENVIRONMENT="$VENV" \
    uv sync --frozen --no-dev --no-editable --reinstall --extra model)
git -C "$REPO" rev-parse HEAD > "$APP_DIR/DEPLOYED_COMMIT"

install -m 0644 "$REPO/systemd/claude-vault.service" "$HOME/.config/systemd/user/claude-vault.service"
systemctl --user daemon-reload
systemctl --user restart claude-vault
systemctl --user --no-pager --lines=0 status claude-vault | head -3
echo "done. MCP server: $VENV/bin/claude-vault-mcp"
