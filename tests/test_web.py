import pytest
from fastapi.testclient import TestClient

from claude_vault.audit import AuditLog
from claude_vault.service import Vault
from claude_vault.store import Store
from claude_vault.web import _csrf, build_ui, ui_token

SECRET = "super-secret-ui-value-123456"


@pytest.fixture
def ui():
    app = build_ui(Vault())
    c = TestClient(app, base_url="http://127.0.0.1:8737")
    tok = ui_token()
    return c, tok


def login(c, tok):
    r = c.get(f"/login?t={tok}", follow_redirects=False)
    assert r.status_code == 303
    return _csrf(tok)


def test_requires_login(ui):
    c, tok = ui
    assert c.get("/").status_code == 401
    assert c.get("/login?t=wrong").status_code == 401


def test_rejects_foreign_host_header(ui):
    c, tok = ui
    login(c, tok)
    assert c.get("/", headers={"host": "evil.example:8737"}).status_code == 400


def test_post_requires_csrf(ui):
    c, tok = ui
    login(c, tok)
    r = c.post("/keys/add", data={"name": "X_KEY", "value": "v", "policy": "ask"}, follow_redirects=False)
    assert r.status_code == 403
    assert not Store().exists("X_KEY")


def test_add_edit_rotate_rename_delete_and_value_never_shown(ui, isolated):
    c, tok = ui
    csrf = login(c, tok)
    r = c.post("/keys/add", data={"csrf": csrf, "name": "OPENAI_API_KEY", "value": SECRET, "policy": "ask",
                                  "description": "dev key", "allow_cmd": ""})
    assert r.status_code == 200 and "Added OPENAI_API_KEY" in r.text
    assert SECRET not in r.text
    assert isolated.data[("claude-vault", "OPENAI_API_KEY")] == SECRET

    c.post("/keys/OPENAI_API_KEY/edit", data={"csrf": csrf, "policy": "allow", "description": "d2", "allow_cmd": "^curl "})
    m = Store().get("OPENAI_API_KEY")
    assert (m.policy, m.description, m.allow_cmd) == ("allow", "d2", "^curl ")

    c.post("/keys/OPENAI_API_KEY/rotate", data={"csrf": csrf, "value": "new-value-abcdef"})
    assert isolated.data[("claude-vault", "OPENAI_API_KEY")] == "new-value-abcdef"

    c.post("/keys/OPENAI_API_KEY/rename", data={"csrf": csrf, "new_name": "OPENAI_KEY"})
    assert Store().exists("OPENAI_KEY")

    r = c.post("/keys/OPENAI_KEY/delete", data={"csrf": csrf, "confirm": "nope"})
    assert "to confirm" in r.text and Store().exists("OPENAI_KEY")
    c.post("/keys/OPENAI_KEY/delete", data={"csrf": csrf, "confirm": "OPENAI_KEY"})
    assert not Store().exists("OPENAI_KEY")

    for page in ("/", "/history", "/settings", "/model"):
        assert SECRET not in c.get(page).text and "new-value-abcdef" not in c.get(page).text

    actions = [e["action"] for e in AuditLog().iter() if e.get("event") == "admin"]
    assert actions == ["add", "policy", "rotate", "rename", "delete"]


def test_history_shows_runs_and_labels(ui):
    c, tok = ui
    csrf = login(c, tok)
    e = AuditLog().append({"event": "run", "secrets": ["K"], "command": "make deploy", "cwd": "/srv",
                           "approved": True, "decided_by": "human", "reasons": ["approved by you"]})
    r = c.get("/history")
    assert "make deploy" in r.text and "log intact" in r.text
    c.post("/history/label", data={"csrf": csrf, "hash": e["hash"], "approve": "yes", "risk": "routine"})
    assert "routine" in c.get("/history").text


def test_security_headers(ui):
    c, tok = ui
    login(c, tok)
    r = c.get("/")
    assert "default-src 'none'" in r.headers["content-security-policy"]
    assert r.headers["cache-control"] == "no-store"
