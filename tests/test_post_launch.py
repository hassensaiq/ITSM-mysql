import io
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest
from fastapi.testclient import TestClient


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    tmp_dir = tmp_path_factory.mktemp("nettrack_post_launch_test")
    db_path = tmp_dir / "test_post_launch.db"
    os.environ["DATABASE_URL"] = f"sqlite:///{db_path.as_posix()}"
    os.environ["AUTO_SEED"] = "true"
    os.environ["DISABLE_TELEGRAM_POLLING"] = "true"
    os.environ["LOCAL_AI_ENABLED"] = "false"

    from app.database import SessionLocal
    from app.main import app
    from app.models import AppSetting

    with TestClient(app) as c:
        db = SessionLocal()
        try:
            row = db.query(AppSetting).filter(AppSetting.key == "admin_auth_enabled").first()
            if row is not None:
                row.value = "false"
                db.commit()
        finally:
            db.close()
        yield c


def _login(client: TestClient, username: str, password: str):
    client.cookies.clear()
    return client.post(
        "/login",
        data={"username": username, "password": password, "next_url": "/dashboard"},
        follow_redirects=False,
    )


def test_xla_feedback_analytics_playbooks_and_local_ai(client: TestClient, monkeypatch):
    from agent.client_agent import WHITELISTED_PLAYBOOK_HANDLERS
    from app.database import SessionLocal
    from app.models import Ticket

    # Ensure new playbooks are registered on the agent
    assert "restart_windows_update" in WHITELISTED_PLAYBOOK_HANDLERS
    assert "clear_browser_cache" in WHITELISTED_PLAYBOOK_HANDLERS

    for uname, fname, role, pw in [
        ("pl_admin", "PL Admin", "admin", "AdminPass#123"),
        ("pl_mgr", "PL Manager", "manager", "MgrPass#123"),
        ("pl_tech", "PL Tech", "technician", "TechPass#123"),
        ("pl_viewer", "PL Viewer", "viewer", "ViewPass#123"),
    ]:
        r = client.post(
            "/users",
            data={
                "username": uname,
                "full_name": fname,
                "role": role,
                "password": pw,
                "confirm_password": pw,
            },
            follow_redirects=True,
        )
        assert r.status_code == 200

    assert client.post("/users/toggle-auth", data={"enable": "true"}, follow_redirects=True).status_code == 200

    db = SessionLocal()
    try:
        open_tkt = db.query(Ticket).filter(Ticket.status != "Resolved").first()
        res_tkt = Ticket(
            ticket_code="TCK-9955",
            title="Resolved printer issue",
            requester="Alice Client",
            department="IT",
            category="Other",
            priority="Low",
            status="Resolved",
        )
        db.add(res_tkt)
        db.commit()
        db.refresh(res_tkt)
        open_id = open_tkt.id
        res_id = res_tkt.id
    finally:
        db.close()

    # 1. XLA Feedback cannot be submitted on an Open ticket (400), succeeds on Resolved ticket & upserts
    client.cookies.clear()
    bad_fb = client.post(
        f"/api/tickets/{open_id}/feedback",
        json={"rating": 5, "comment": "Too early"},
    )
    assert bad_fb.status_code == 400

    fb1 = client.post(
        f"/api/tickets/{res_id}/feedback",
        json={"rating": 4, "comment": "Good help"},
    )
    assert fb1.status_code == 200
    assert fb1.json()["rating"] == 4

    # Upsert updates rating cleanly without duplicate error
    fb2 = client.post(
        f"/api/tickets/{res_id}/feedback",
        json={"rating": 5, "comment": "Even better after follow-up"},
    )
    assert fb2.status_code == 200
    assert fb2.json()["rating"] == 5

    # Client portal lookup renders rating widget for resolved ticket
    portal_res = client.get("/submit-ticket?code=TCK-9955")
    assert portal_res.status_code == 200
    assert "Rate your IT support experience" in portal_res.text

    # 2. XLA Analytics RBAC (viewer & technician -> 403, manager & admin -> 200)
    _login(client, "pl_viewer", "ViewPass#123")
    assert client.get("/api/analytics/xla").status_code == 403
    assert client.post(f"/api/tickets/{res_id}/summarize").status_code == 403

    _login(client, "pl_tech", "TechPass#123")
    assert client.get("/api/analytics/xla").status_code == 403

    # Technician CAN call summarize (off by default -> enabled=False)
    ai_off = client.post(f"/api/tickets/{res_id}/summarize")
    assert ai_off.status_code == 200
    assert ai_off.json() == {
        "enabled": False,
        "summary": None,
        "message": "Local AI is disabled. Enable LOCAL_AI_ENABLED=true with Ollama to use.",
    }

    # Manager CAN view XLA analytics and dashboard shows XLA average
    _login(client, "pl_mgr", "MgrPass#123")
    xla_resp = client.get("/api/analytics/xla")
    assert xla_resp.status_code == 200
    xla_data = xla_resp.json()
    assert xla_data["total_responses"] == 1
    assert xla_data["average_rating"] == 5.0
    assert xla_data["distribution"]["5"] == 1

    dash = client.get("/dashboard")
    assert dash.status_code == 200
    assert "5.0/5" in dash.text

    # 3. Local AI enabled path (mocked local Ollama response)
    monkeypatch.setenv("LOCAL_AI_ENABLED", "true")
    monkeypatch.setenv("LOCAL_AI_URL", "http://localhost:11434")
    monkeypatch.setenv("LOCAL_AI_MODEL", "llama3.2")

    class _FakeResp:
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def read(self):
            return json.dumps({"response": "- Summary: Printer fixed\n- KB Draft: Restart Spooler"}).encode("utf-8")

    import urllib.request
    monkeypatch.setattr(urllib.request, "urlopen", lambda req, timeout=25: _FakeResp())

    ai_on = client.post(f"/api/tickets/{res_id}/summarize")
    assert ai_on.status_code == 200
    assert ai_on.json()["enabled"] is True
    assert "Printer fixed" in ai_on.json()["summary"]

    # Clean up auth toggle
    _login(client, "pl_admin", "AdminPass#123")
    client.post("/users/toggle-auth", data={"enable": "false"}, follow_redirects=True)
