import csv
import io
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest
from fastapi.testclient import TestClient


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    tmp_dir = tmp_path_factory.mktemp("nettrack_tier2_test")
    db_path = tmp_dir / "test_tier2.db"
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


def test_tier2_rbac_audit_logs_remote_and_file_transfer(client: TestClient):
    from app.database import SessionLocal
    from app.models import Device, SecurityAuditLog, StaffUser, TeamMember, Ticket

    # Create 1 user per role while in Open LAN Mode (or after creating admin)
    users_to_create = [
        ("t2_admin", "Tier2 Admin", "admin", "AdminPass#123"),
        ("t2_manager", "Tier2 Manager", "manager", "MgrPass#123"),
        ("t2_tech", "Tier2 Tech", "technician", "TechPass#123"),
        ("t2_viewer", "Tier2 Viewer", "viewer", "ViewPass#123"),
    ]
    for uname, fname, role, pw in users_to_create:
        resp = client.post(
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
        assert resp.status_code == 200
        assert uname in resp.text

    # Enable login protection
    en = client.post("/users/toggle-auth", data={"enable": "true"}, follow_redirects=True)
    assert en.status_code == 200

    db = SessionLocal()
    try:
        dev = db.query(Device).filter(Device.device_type == "PC").first() or db.query(Device).first()
        tkt = db.query(Ticket).first()
        member = db.query(TeamMember).first()
        viewer_user = db.query(StaffUser).filter(StaffUser.username == "t2_viewer").first()
        dev_id = dev.id
        dev_ip = dev.ip_address
        tkt_id = tkt.id
        member_id = member.id
        viewer_id = viewer_user.id

        # Create a ticket owned by t2_viewer so viewer ticket filtering can be verified
        own_tkt = Ticket(
            ticket_code="TCK-9901",
            title="Viewer own printer issue",
            requester="Tier2 Viewer",
            department="IT",
            category="Other",
            priority="Low",
            status="Open",
        )
        db.add(own_tkt)
        db.commit()
    finally:
        db.close()

    # 1. LOGIN_FAILED audit test
    bad_login = _login(client, "t2_admin", "WrongPassword!")
    assert bad_login.status_code == 401

    # 2. Sign in as viewer -> restricted to own tickets & client portal
    r_view = _login(client, "t2_viewer", "ViewPass#123")
    assert r_view.status_code == 303
    assert r_view.headers["location"] == "/tickets"

    own_list = client.get("/tickets")
    assert own_list.status_code == 200
    assert "TCK-9901" in own_list.text
    assert "Audit Logs" not in own_list.text

    assert client.get("/audit-logs").status_code == 403
    assert client.get("/api/audit-logs").status_code == 403
    assert client.get(f"/devices/{dev_id}/remote").status_code == 403
    assert client.post(
        f"/api/devices/{dev_id}/files/upload",
        files={"file": ("note.txt", b"hello", "text/plain")},
    ).status_code == 403

    # 3. Sign in as technician -> remote viewer + per-PC file transfer work; audit & dispatch denied
    r_tech = _login(client, "t2_tech", "TechPass#123")
    assert r_tech.status_code == 303

    # Cannot see Audit Logs or dispatch tickets
    audit_denied_html = client.get("/audit-logs")
    assert audit_denied_html.status_code == 403
    assert "403 Forbidden" in audit_denied_html.text
    assert client.get("/api/audit-logs").status_code == 403
    assert client.post(f"/tickets/{tkt_id}/assign", data={"assigned_to_id": str(member_id)}).status_code == 403

    # Remote screen HTTP + WebSocket session audit (START + END)
    assert client.get(f"/devices/{dev_id}/remote").status_code == 200
    with client.websocket_connect(f"/ws/remote/viewer/{dev_id}") as ws:
        msg = ws.receive_text()
        assert "waiting_for_agent" in msg or "agent_online" in msg

    # Per-PC file transfer: upload, list, download, path traversal block, delete
    up_resp = client.post(
        f"/api/devices/{dev_id}/files/upload",
        files={"file": ("diag_log.txt", b"sample diagnostic log bytes", "text/plain")},
    )
    assert up_resp.status_code == 200
    uploaded_name = up_resp.json()["file"]["filename"]

    ls_resp = client.get(f"/api/devices/{dev_id}/files")
    assert ls_resp.status_code == 200
    assert any(f["name"] == uploaded_name for f in ls_resp.json()["files"])

    dl_resp = client.get(f"/api/devices/{dev_id}/files/{uploaded_name}")
    assert dl_resp.status_code == 200
    assert dl_resp.content == b"sample diagnostic log bytes"

    # Path traversal attempt must fail cleanly
    trav_resp = client.get(f"/api/devices/{dev_id}/files/..%2F..%2F.env")
    assert trav_resp.status_code == 404

    del_resp = client.delete(f"/api/devices/{dev_id}/files/{uploaded_name}")
    assert del_resp.status_code == 200
    assert del_resp.json()["ok"] is True

    # 4. Sign in as manager -> can dispatch tickets & read/export audit logs, cannot open remote viewer or change roles
    r_mgr = _login(client, "t2_manager", "MgrPass#123")
    assert r_mgr.status_code == 303

    assign_resp = client.post(f"/tickets/{tkt_id}/assign", data={"assigned_to_id": str(member_id)})
    assert assign_resp.status_code == 200

    assert client.get(f"/devices/{dev_id}/remote").status_code == 403
    with pytest.raises(Exception):
        with client.websocket_connect(f"/ws/viewer/{dev_ip}"):
            pass

    audit_page = client.get("/audit-logs")
    assert audit_page.status_code == 200
    assert "Security Audit Logs" in audit_page.text
    assert "Download CSV" in audit_page.text

    # 5. Sign in as admin -> change viewer role -> logs ROLE_CHANGED
    r_adm = _login(client, "t2_admin", "AdminPass#123")
    assert r_adm.status_code == 303

    role_chg = client.post(
        f"/users/{viewer_id}/edit",
        data={
            "full_name": "Tier2 Viewer",
            "role": "technician",
            "is_active": "on",
        },
        follow_redirects=True,
    )
    assert role_chg.status_code == 200

    # Verify audit API filters, ordering, CSV export, and immutability (no PUT/DELETE)
    logs_resp = client.get("/api/audit-logs?limit=200")
    assert logs_resp.status_code == 200
    logs = logs_resp.json()
    actions = {item["action"] for item in logs}
    assert {
        "LOGIN_FAILED",
        "LOGIN_SUCCESS",
        "ACCESS_DENIED",
        "REMOTE_SESSION_START",
        "REMOTE_SESSION_END",
        "FILE_UPLOAD",
        "FILE_DOWNLOAD",
        "FILE_DELETE",
        "ROLE_CHANGED",
    }.issubset(actions)

    # Verify ROLE_CHANGED details
    rc_items = client.get("/api/audit-logs?action=ROLE_CHANGED").json()
    assert len(rc_items) >= 1
    assert rc_items[0]["details"]["old_role"] == "viewer"
    assert rc_items[0]["details"]["new_role"] == "technician"

    # Verify REMOTE_SESSION_END has duration_seconds
    rs_end = client.get(f"/api/audit-logs?action=REMOTE_SESSION_END&target_device_id={dev_id}").json()
    assert len(rs_end) >= 1
    assert "duration_seconds" in rs_end[0]["details"]

    # Verify CSV export
    csv_resp = client.get("/api/audit-logs/export?action=FILE_UPLOAD")
    assert csv_resp.status_code == 200
    assert "text/csv" in csv_resp.headers["content-type"]
    rows = list(csv.reader(io.StringIO(csv_resp.text)))
    assert rows[0][6] == "action"
    assert any(r[6] == "FILE_UPLOAD" for r in rows[1:])

    # Verify no UPDATE/DELETE endpoints exist on /api/audit-logs
    assert client.delete("/api/audit-logs").status_code == 405
    assert client.put("/api/audit-logs").status_code == 405

    # Disable auth back cleanly
    client.post("/users/toggle-auth", data={"enable": "false"}, follow_redirects=True)
