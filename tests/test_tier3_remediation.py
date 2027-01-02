import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest
from fastapi.testclient import TestClient


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    tmp_dir = tmp_path_factory.mktemp("nettrack_tier3_test")
    db_path = tmp_dir / "test_tier3.db"
    os.environ["DATABASE_URL"] = f"sqlite:///{db_path.as_posix()}"
    os.environ["AUTO_SEED"] = "true"
    os.environ["DISABLE_TELEGRAM_POLLING"] = "true"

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


def test_tier3_remediation_rbac_whitelist_agent_and_audit(client: TestClient):
    from agent.client_agent import execute_whitelisted_playbook
    from app.database import SessionLocal
    from app.models import Device, Ticket

    # Create users across roles
    for uname, fname, role, pw in [
        ("t3_admin", "T3 Admin", "admin", "AdminPass#123"),
        ("t3_mgr", "T3 Manager", "manager", "MgrPass#123"),
        ("t3_tech", "T3 Tech", "technician", "TechPass#123"),
        ("t3_viewer", "T3 Viewer", "viewer", "ViewPass#123"),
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
        dev = db.query(Device).filter(Device.device_type == "PC").first() or db.query(Device).first()
        tkt = db.query(Ticket).filter(Ticket.device_id.isnot(None)).first() or db.query(Ticket).first()
        if tkt.device_id is None:
            tkt.device_id = dev.id
            db.commit()
        dev_id = tkt.device_id
        tkt_id = tkt.id

        unlinked_tkt = Ticket(
            ticket_code="TCK-9933",
            title="No device linked ticket",
            requester="T3 Viewer",
            department="IT",
            category="Other",
            priority="Low",
            status="Open",
        )
        db.add(unlinked_tkt)
        db.commit()
        db.refresh(unlinked_tkt)
        unlinked_id = unlinked_tkt.id
    finally:
        db.close()

    # 1. Viewer cannot list playbooks or trigger remediation
    _login(client, "t3_viewer", "ViewPass#123")
    assert client.get("/api/remediation/playbooks").status_code == 403
    assert client.post(f"/api/tickets/{tkt_id}/remediations", json={"playbook_key": "flush_dns"}).status_code == 403
    drawer_v = client.get(f"/tickets/{unlinked_id}/drawer")
    assert "Quick Remediation" not in drawer_v.text

    # 2. Manager can list playbooks and view history, but CANNOT trigger remediation (403)
    _login(client, "t3_mgr", "MgrPass#123")
    pb_resp = client.get("/api/remediation/playbooks")
    assert pb_resp.status_code == 200
    keys = {p["key"] for p in pb_resp.json()}
    assert keys == {
        "restart_print_spooler",
        "flush_dns",
        "renew_ip",
        "clear_temp_cache",
        "restart_windows_update",
        "clear_browser_cache",
        "disable_copilot",
        "clean_windows_update_cache",
        "optimize_windows_bloat",
    }

    assert client.get(f"/api/tickets/{tkt_id}/remediations").status_code == 200
    assert client.post(f"/api/tickets/{tkt_id}/remediations", json={"playbook_key": "flush_dns"}).status_code == 403
    drawer_m = client.get(f"/tickets/{tkt_id}/drawer")
    assert drawer_m.status_code == 200
    assert "Quick Remediation" not in drawer_m.text

    # 3. Technician sees Quick Remediation panel, rejects unknown playbook with 400, rejects unlinked ticket with 400
    _login(client, "t3_tech", "TechPass#123")
    drawer_t = client.get(f"/tickets/{tkt_id}/drawer")
    assert drawer_t.status_code == 200
    assert "Quick Remediation" in drawer_t.text

    bad_pb = client.post(f"/api/tickets/{tkt_id}/remediations", json={"playbook_key": "rm -rf /"})
    assert bad_pb.status_code == 400

    no_dev = client.post(f"/api/tickets/{unlinked_id}/remediations", json={"playbook_key": "flush_dns"})
    assert no_dev.status_code == 400

    # Trigger when offline -> marks status="offline" and audits REMEDIATION_TRIGGERED + REMEDIATION_FAILED
    off_run = client.post(f"/api/tickets/{tkt_id}/remediations", json={"playbook_key": "flush_dns"})
    assert off_run.status_code == 200
    assert off_run.json()["status"] == "offline"
    assert off_run.json()["requested_by_username"] == "t3_tech"

    # 4. Agent result callback endpoint + invalid X-Agent-Token rejection + truncation
    # Simulate an active pending run by calling result on a newly created pending run
    from app.database import SessionLocal as SL
    from app.models import TicketRemediationRun

    db = SL()
    try:
        pending_run = TicketRemediationRun(
            ticket_id=tkt_id,
            device_id=dev_id,
            requested_by_username="t3_tech",
            playbook_key="flush_dns",
            status="pending",
        )
        db.add(pending_run)
        db.commit()
        db.refresh(pending_run)
        pending_id = pending_run.id
    finally:
        db.close()

    # Wrong X-Agent-Token is rejected 401
    bad_tok = client.post(
        f"/api/remediations/{pending_id}/result",
        json={"run_id": pending_id, "status": "success", "output_summary": "ok", "exit_code": 0, "duration_ms": 50},
        headers={"X-Agent-Token": "invalid-token"},
    )
    assert bad_tok.status_code == 401

    long_output = "A" * 2500
    ok_res = client.post(
        f"/api/remediations/{pending_id}/result",
        json={"run_id": pending_id, "status": "success", "output_summary": long_output, "exit_code": 0, "duration_ms": 120},
    )
    assert ok_res.status_code == 200
    assert ok_res.json()["status"] == "success"
    assert len(ok_res.json()["output_summary"]) == 2000

    # History ordered newest first
    hist = client.get(f"/api/tickets/{tkt_id}/remediations")
    assert hist.status_code == 200
    assert hist.json()[0]["id"] == pending_id

    # Agent local whitelist check rejects arbitrary command
    disallowed = execute_whitelisted_playbook(999, "powershell -enc abc")
    assert disallowed["status"] == "failed"
    assert disallowed["output_summary"] == "Unknown or disallowed playbook"

    # 5. Admin verifies audit logs recorded REMEDIATION_TRIGGERED, REMEDIATION_COMPLETED, REMEDIATION_FAILED
    _login(client, "t3_admin", "AdminPass#123")
    logs = client.get("/api/audit-logs?limit=100").json()
    actions = {item["action"] for item in logs}
    assert {"REMEDIATION_TRIGGERED", "REMEDIATION_COMPLETED", "REMEDIATION_FAILED", "ACCESS_DENIED"}.issubset(actions)

    # Clean up auth toggle
    client.post("/users/toggle-auth", data={"enable": "false"}, follow_redirects=True)
