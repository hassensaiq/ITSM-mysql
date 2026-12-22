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
    tmp_dir = tmp_path_factory.mktemp("nettrack_ip_phones_test")
    db_path = tmp_dir / "test_ip_phones.db"
    if "DATABASE_URL" not in os.environ:
        os.environ["DATABASE_URL"] = f"sqlite:///{db_path.as_posix()}"
    os.environ["AUTO_SEED"] = "true"
    os.environ["DISABLE_TELEGRAM_POLLING"] = "true"
    os.environ.setdefault("ZABBIX_WEBHOOK_SECRET", "test-zabbix-secret-123")

    from app.main import app

    with TestClient(app) as c:
        yield c


def _ensure_role_users():
    from app.database import SessionLocal
    from app.models import AppSetting, StaffUser
    from app.security import hash_admin_password

    db = SessionLocal()
    try:
        setting = db.query(AppSetting).filter(AppSetting.key == "admin_auth_enabled").first()
        if setting is None:
            db.add(AppSetting(key="admin_auth_enabled", value="true"))
        else:
            setting.value = "true"
        specs = [
            ("ip_admin", "IP Admin", "admin", "IpAdminPass#123"),
            ("ip_manager", "IP Manager", "manager", "IpMgrPass#123"),
            ("ip_tech", "IP Tech", "technician", "IpTechPass#123"),
            ("ip_viewer", "IP Viewer", "viewer", "IpViewPass#123"),
        ]
        for uname, fname, role, pw in specs:
            existing = db.query(StaffUser).filter(StaffUser.username == uname).first()
            if existing is None:
                db.add(
                    StaffUser(
                        username=uname,
                        full_name=fname,
                        role=role,
                        password_hash=hash_admin_password(pw),
                        is_active=True,
                    )
                )
        db.commit()
    finally:
        db.close()


def _login(client: TestClient, username: str, password: str):
    client.cookies.clear()
    return client.post(
        "/login",
        data={"username": username, "password": password, "next_url": "/dashboard"},
        follow_redirects=False,
    )


def test_ip_phone_schema_normalization():
    from pydantic import ValidationError
    from app.schemas.ip_phones import IpPhoneCreate

    created = IpPhoneCreate(
        extension=" 205 ",
        display_name=" Reception Desk ",
        mac_address="aa-bb-cc-11-22-33",
    )
    assert created.extension == "205"
    assert created.display_name == "Reception Desk"
    assert created.mac_address == "AA:BB:CC:11:22:33"

    with pytest.raises(ValidationError):
        IpPhoneCreate(extension="   ", display_name="Bad Ext", mac_address="AA:BB:CC:DD:EE:FF")


def test_ip_phones_crud_rbac_audit_export_ticket_and_zabbix(client: TestClient):
    _ensure_role_users()

    # 1. Unauthenticated access denied
    client.cookies.clear()
    assert client.get("/api/ip-phones").status_code == 401

    # 2. Technician creates two IP phones
    assert _login(client, "ip_tech", "IpTechPass#123").status_code in (302, 303)
    p1_resp = client.post(
        "/api/ip-phones",
        json={
            "extension": "7101",
            "display_name": "ER Nurse Station 1",
            "department": "Clinical/Medical",
            "vendor": "Yealink",
            "model": "SIP-T46U",
            "serial_number": "YL-7101-SN",
            "mac_address": "805e.c011.2233",
            "ip_address": "10.50.10.21",
            "voice_vlan": "50",
            "switch_name": "SW-ER-01",
            "switch_port": "Gi1/0/8",
            "poe_status": "up",
            "registration_status": "online",
            "notes": "Mounted at main triage desk",
        },
    )
    assert p1_resp.status_code == 201, p1_resp.text
    phone1 = p1_resp.json()
    assert phone1["mac_address"] == "80:5E:C0:11:22:33"
    phone1_id = phone1["id"]

    p2_resp = client.post(
        "/api/ip-phones",
        json={
            "extension": "7102",
            "display_name": "Pharmacy Counter",
            "department": "Pharmacy",
            "vendor": "Cisco",
            "model": "CP-7841",
            "mac_address": "aabb-ccdd-ee02",
            "ip_address": "10.50.10.22",
            "voice_vlan": "50",
            "switch_name": "SW-PHARM-01",
            "switch_port": "Gi1/0/3",
            "poe_status": "down",
            "registration_status": "offline",
        },
    )
    assert p2_resp.status_code == 201, p2_resp.text
    phone2_id = p2_resp.json()["id"]

    # Duplicate extension -> 409
    dup = client.post(
        "/api/ip-phones",
        json={
            "extension": "7101",
            "display_name": "Duplicate",
            "mac_address": "11:22:33:44:55:66",
        },
    )
    assert dup.status_code == 409

    # 3. Search & filter checks
    q_res = client.get("/api/ip-phones", params={"q": "805ec011"})
    assert q_res.status_code == 200
    assert [r["extension"] for r in q_res.json()] == ["7101"]

    sw_res = client.get("/api/ip-phones", params={"switch_name": "SW-PHARM-01", "registration_status": "offline"})
    assert sw_res.status_code == 200
    assert [r["extension"] for r in sw_res.json()] == ["7102"]

    # 4. Update phone as manager
    assert _login(client, "ip_manager", "IpMgrPass#123").status_code in (302, 303)
    upd_res = client.put(
        f"/api/ip-phones/{phone2_id}",
        json={"registration_status": "online", "poe_status": "up"},
    )
    assert upd_res.status_code == 200
    assert upd_res.json()["registration_status"] == "online"

    # 5. CSV export for technician/manager/admin
    csv_res = client.get("/api/ip-phones/export", params={"voice_vlan": "50"})
    assert csv_res.status_code == 200
    assert "text/csv" in csv_res.headers["content-type"]
    rows = list(csv.reader(io.StringIO(csv_res.text)))
    assert rows[0][1] == "extension"
    assert any(r[1] == "7101" for r in rows[1:])

    # 6. Viewer RBAC: allowed GET /api/ip-phones & GET /api/ip-phones/{id}, denied write/export/page
    assert _login(client, "ip_viewer", "IpViewPass#123").status_code in (302, 303)
    assert client.get("/api/ip-phones").status_code == 200
    assert client.get(f"/api/ip-phones/{phone1_id}").status_code == 200
    assert client.get("/api/ip-phones/export").status_code == 403
    assert client.get("/ip-phones").status_code == 403
    assert client.post(
        "/api/ip-phones",
        json={"extension": "7999", "display_name": "No", "mac_address": "11:22:33:44:55:77"},
    ).status_code == 403
    assert client.put(f"/api/ip-phones/{phone1_id}", json={"notes": "blocked"}).status_code == 403
    assert client.delete(f"/api/ip-phones/{phone1_id}").status_code == 403

    # 7. Technician cannot delete, only admin can
    assert _login(client, "ip_tech", "IpTechPass#123").status_code in (302, 303)
    assert client.delete(f"/api/ip-phones/{phone2_id}").status_code == 403

    # 8. Ticket creation linked to ip_phone_id does NOT trigger PC snapshot
    tkt_res = client.post(
        "/api/tickets",
        json={
            "title": "No dial tone on ER Nurse Station 1",
            "category": "No Dial Tone",
            "priority": "High",
            "ip_phone_id": phone1_id,
        },
    )
    assert tkt_res.status_code == 201, tkt_res.text
    tkt = tkt_res.json()
    assert tkt["ip_phone_id"] == phone1_id
    assert tkt["device_id"] is None

    snaps = client.get(f"/api/tickets/{tkt['id']}/snapshots")
    assert snaps.status_code == 200
    assert snaps.json() == []

    # 9. Detail endpoint includes linked ticket history
    detail = client.get(f"/api/ip-phones/{phone1_id}").json()
    assert any(rt["id"] == tkt["id"] for rt in detail["recent_tickets"])

    # 10. Zabbix webhook fallback matches IP phone and does NOT trigger PC snapshot
    zbx_secret = os.environ.get("ZABBIX_WEBHOOK_SECRET", "test-zabbix-secret-123")
    zbx_res = client.post(
        "/api/webhooks/zabbix",
        headers={"X-Zabbix-Token": zbx_secret},
        json={
            "event_id": "zbx-ipphone-7102",
            "trigger_id": "trig-voip-1",
            "event_status": "PROBLEM",
            "severity": "High",
            "host_name": "7102",
            "host_ip": "10.50.10.22",
            "alert_title": "SIP Registration Lost on Ext 7102",
            "alert_message": "Phone unregistered from CUCM/Asterisk",
        },
    )
    assert zbx_res.status_code == 200, zbx_res.text
    zbx_body = zbx_res.json()
    assert zbx_body["action"] == "created"
    assert zbx_body["device_id"] is None
    assert zbx_body["ip_phone_id"] == phone2_id
    assert client.get(f"/api/tickets/{zbx_body['ticket_id']}/snapshots").json() == []

    # 11. UI views render IP Phones page & IP Phone Info card inside ticket drawer
    page_res = client.get("/ip-phones")
    assert page_res.status_code == 200
    assert "ER Nurse Station 1" in page_res.text
    assert "No dial tone" not in page_res.text  # sanity

    drawer_res = client.get(f"/tickets/{tkt['id']}/drawer")
    assert drawer_res.status_code == 200
    assert "IP Phone Info" in drawer_res.text
    assert "80:5E:C0:11:22:33" in drawer_res.text
    assert "Diagnostic Snapshot" not in drawer_res.text

    raise_res = client.get(f"/tickets?raise_for_phone={phone1_id}")
    assert raise_res.status_code == 200
    assert "No Dial Tone" in raise_res.text
    assert "One-Way Audio" in raise_res.text
    assert "Extension / Name Change" in raise_res.text
    assert "Voicemail Reset" in raise_res.text

    # 12. Admin delete & verify audit logs recorded IP_PHONE_CREATED/UPDATED/DELETED
    assert _login(client, "ip_admin", "IpAdminPass#123").status_code in (302, 303)
    del_res = client.delete(f"/api/ip-phones/{phone2_id}")
    assert del_res.status_code == 200
    assert del_res.json()["deleted_id"] == phone2_id

    audit_created = client.get("/api/audit-logs", params={"action": "IP_PHONE_CREATED"}).json()
    audit_updated = client.get("/api/audit-logs", params={"action": "IP_PHONE_UPDATED"}).json()
    audit_deleted = client.get("/api/audit-logs", params={"action": "IP_PHONE_DELETED"}).json()
    assert len(audit_created) >= 2
    assert len(audit_updated) >= 1
    assert len(audit_deleted) >= 1

    # 13. CSV Import updates existing phone by IP and creates new rows
    csv_body = (
        "extension,display_name,department,vendor,model,mac_address,ip_address,voice_vlan,switch_name,switch_port\n"
        "7105,Alcatel Triage,ER,Alcatel-Lucent,8028s,aa:bb:cc:dd:11:22,10.24.0.99,12,SW-ER-01,Gi1/0/9\n"
        "7101,ER Nurse Main Updated,Clinical/Medical,Yealink,SIP-T46U,805e.c011.2233,10.50.10.21,50,SW-ER-01,Gi1/0/8\n"
    )
    imp_res = client.post(
        "/api/ip-phones/import-csv",
        files={"file": ("phones.csv", csv_body.encode("utf-8"), "text/csv")},
    )
    assert imp_res.status_code == 200, imp_res.text
    imp_json = imp_res.json()
    assert imp_json["created"] >= 1
    assert imp_json["updated"] >= 1

    # Scan endpoint rejects invalid CIDR cleanly and viewer gets 403
    bad_scan = client.post("/api/ip-phones/scan", json={"subnet_cidr": "not-a-cidr"})
    assert bad_scan.status_code == 400
    assert _login(client, "ip_viewer", "IpViewPass#123").status_code in (302, 303)
    assert client.post("/api/ip-phones/scan", json={"subnet_cidr": "10.24.0.0/30"}).status_code == 403
    assert client.post(
        "/api/ip-phones/import-csv",
        files={"file": ("x.csv", b"extension,display_name\n99,Test\n", "text/csv")},
    ).status_code == 403


def test_ip_phone_scan_upgrades_placeholder_extension_with_sip_id(client: TestClient, monkeypatch):
    import app.routers.ip_phones as ip_mod

    _login(client, "ip_admin", "IpAdminPass#123")
    # Seed a placeholder L3 row matching IP 10.24.0.210
    p_resp = client.post(
        "/api/ip-phones",
        json={
            "extension": "10.24.0.210",
            "display_name": "Alcatel-Lucent (10.24.0.210)",
            "mac_address": "Pending (L3)",
            "ip_address": "10.24.0.210",
            "voice_vlan": "12",
            "registration_status": "unknown",
        },
    )
    assert p_resp.status_code == 201
    phone_id = p_resp.json()["id"]

    async def _fake_scan(_cidr: str):
        return [
            {
                "ip": "10.24.0.210",
                "vendor": "Grandstream",
                "extension": "7888",
                "display_name": "ER Charge Nurse",
                "sip_server": "10.24.0.10:5070",
                "reg_status": "online",
            }
        ]

    monkeypatch.setattr(ip_mod, "scan_voice_subnet", _fake_scan)
    scan_res = client.post("/api/ip-phones/scan", json={"subnet_cidr": "10.24.0.0/24", "voice_vlan": "12"})
    assert scan_res.status_code == 200
    assert scan_res.json()["updated_online"] >= 1

    updated = client.get(f"/api/ip-phones/{phone_id}").json()
    assert updated["extension"] == "7888"
    assert updated["display_name"] == "ER Charge Nurse"
    assert updated["registration_status"] == "online"
