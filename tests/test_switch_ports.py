import io
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest
from fastapi.testclient import TestClient
from openpyxl import load_workbook


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    tmp_dir = tmp_path_factory.mktemp("nettrack_switch_ports_test")
    db_path = tmp_dir / "test_switch_ports.db"
    if "DATABASE_URL" not in os.environ:
        os.environ["DATABASE_URL"] = f"sqlite:///{db_path.as_posix()}"
    os.environ["AUTO_SEED"] = "true"
    os.environ["DISABLE_TELEGRAM_POLLING"] = "true"

    from app.main import app

    with TestClient(app) as c:
        yield c


def _ensure_users():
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
        for uname, fname, role, pw in [
            ("sp_admin", "SP Admin", "admin", "SpAdmin#123"),
            ("sp_tech", "SP Tech", "technician", "SpTech#123"),
            ("sp_viewer", "SP Viewer", "viewer", "SpViewer#123"),
        ]:
            if not db.query(StaffUser).filter(StaffUser.username == uname).first():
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


def test_parse_mac_tables_and_skip_trunk_ports():
    from app.services.switch_port_sync import (
        filter_edge_port_entries,
        normalize_mac_key,
        parse_switch_mac_table,
    )

    assert normalize_mac_key("14-fe-b5-aa-bb-cc") == "14FEB5AABBCC"
    assert normalize_mac_key("14fe.b5aa.bbcc") == "14FEB5AABBCC"

    cisco_and_hp_output = """
SW-FL2-01#show mac address-table
          Mac Address Table
-------------------------------------------
Vlan    Mac Address       Type        Ports
----    -----------       --------    -----
  10    14fe.b5aa.bbcc    DYNAMIC     Gi1/0/14
  12    805e.c011.2233    DYNAMIC     Gi1/0/15
  10    0011.2233.4401    DYNAMIC     Gi1/0/48
  10    0011.2233.4402    DYNAMIC     Gi1/0/48
  10    0011.2233.4403    DYNAMIC     Gi1/0/48
  10    0011.2233.4404    DYNAMIC     Gi1/0/48
  10    0011.2233.4405    DYNAMIC     Gi1/0/48
  10    0011.2233.4406    DYNAMIC     Gi1/0/48
  10    aabb.ccdd.eeff    STATIC      CPU
  10    00aa.bbcc.1122    DYNAMIC     Po1

Status and Counters - Address Table
  MAC Address   Port     VLAN
  ------------- -------- ----
  005056-ab1234 A14      20

    Vlan          Mac Address         Port       Type
------------ --------------------- ---------- ----------
     1         04:5f:b9:d7:89:93       0         self
    12         80:5e:c0:11:22:44      gi1/0/7    dynamic

Interface Admin  Oper   Power   Device              Class Max
Gi1/0/15  auto   on     15.4    Alcatel-Lucent      3     30.0
"""
    entries = parse_switch_mac_table(cisco_and_hp_output)
    edge = filter_edge_port_entries(entries, max_macs_per_port=5)

    assert edge["14FEB5AABBCC"] == ("10", "Gi1/0/14")
    assert edge["805EC0112233"] == ("12", "Gi1/0/15")
    assert edge["805EC0112244"] == ("12", "gi1/0/7")
    assert edge["005056AB1234"] == ("20", "A14")
    assert "045FB9D78993" not in edge
    # Uplink/trunk port with >5 MACs and CPU/Po1 must be excluded
    assert "001122334401" not in edge
    assert "AABBCCDDEEFF" not in edge
    assert "00AABBCC1122" not in edge


def test_sync_switch_ports_endpoint_rbac_devices_api_and_ui(client: TestClient, monkeypatch):
    from app.database import SessionLocal
    from app.models import Device, IpPhone, VLAN
    import app.services.switch_port_sync as sync_mod

    _ensure_users()
    db = SessionLocal()
    try:
        v10 = db.query(VLAN).filter(VLAN.vlan_id == 10).first()
        sw = Device(
            hostname="SW-FL2-01",
            device_type="Switch",
            ip_address="10.99.10.250",
            vlan_id=v10.id if v10 else None,
            status="Online",
        )
        pc = Device(
            hostname="NURSE-PC-99",
            device_type="PC",
            ip_address="10.99.10.99",
            mac_address="14-FE-B5-AA-BB-99",
            vlan_id=v10.id if v10 else None,
            status="Online",
        )
        ph = IpPhone(
            extension="9912",
            display_name="ER Desk 99",
            mac_address="80:5E:C0:11:22:99",
            ip_address="10.24.0.249",
            voice_vlan="12",
            registration_status="online",
        )
        db.add_all([sw, pc, ph])
        db.commit()
        db.refresh(pc)
        db.refresh(ph)
        pc_id, ph_id = pc.id, ph.id
    finally:
        db.close()

    def _fake_fetcher(ip: str, creds, ssh_port: int = 22):
        if ip != "10.99.10.250":
            return False, None, "unreachable"
        return (
            True,
            "SW-FL2-01",
            """
SW-FL2-01#show mac address-table
  10    14fe.b5aa.bb99    DYNAMIC     Gi1/0/14
  12    805e.c011.2299    DYNAMIC     Gi1/0/15
  10    0011.2233.4411    DYNAMIC     Gi1/0/48
  10    0011.2233.4412    DYNAMIC     Gi1/0/48
  10    0011.2233.4413    DYNAMIC     Gi1/0/48
  10    0011.2233.4414    DYNAMIC     Gi1/0/48
  10    0011.2233.4415    DYNAMIC     Gi1/0/48
  10    0011.2233.4416    DYNAMIC     Gi1/0/48
Interface Admin  Oper   Power   Device              Class Max
Gi1/0/15  auto   on     15.4    VoIP Phone          3     30.0
""",
        )

    monkeypatch.setattr(sync_mod, "fetch_switch_mac_table_ssh", _fake_fetcher)
    orig_standalone = sync_mod.run_sync_switch_ports_standalone

    def _patched_standalone(global_creds, max_macs_per_port=5):
        db2 = SessionLocal()
        try:
            creds_in = global_creds or [("switch_ro", "dummy", "Switch / Linux SSH")]
            return sync_mod.sync_switch_ports_db(
                db2,
                global_creds=creds_in,
                max_macs_per_port=max_macs_per_port,
                fetcher=_fake_fetcher,
            )
        finally:
            db2.close()

    import app.routers.devices as dev_router
    monkeypatch.setattr(dev_router, "run_sync_switch_ports_standalone", _patched_standalone)

    # Viewer denied
    assert _login(client, "sp_viewer", "SpViewer#123").status_code in (302, 303)
    assert client.post("/api/devices/sync-switch-ports").status_code == 403
    assert client.get("/api/devices").status_code == 403

    # Technician triggers read-only sync
    assert _login(client, "sp_tech", "SpTech#123").status_code in (302, 303)
    sync_resp = client.post("/api/devices/sync-switch-ports")
    assert sync_resp.status_code == 200, sync_resp.text
    sdata = sync_resp.json()
    assert sdata["switches_scanned"] >= 1
    assert sdata["devices_matched"] >= 1
    assert sdata["phones_matched"] >= 1

    # Verify GET /api/devices returns switch port fields
    api_devs = client.get("/api/devices", params={"q": "Gi1/0/14"}).json()
    matched = [d for d in api_devs if d["id"] == pc_id]
    assert len(matched) == 1
    assert matched[0]["switch_name"] == "SW-FL2-01"
    assert matched[0]["switch_port"] == "Gi1/0/14"
    assert matched[0]["switch_vlan"] == "10"
    assert matched[0]["port_last_seen_at"] is not None

    # Verify IP phone also enriched with switch port and PoE status
    ph_detail = client.get(f"/api/ip-phones/{ph_id}").json()
    assert ph_detail["switch_name"] == "SW-FL2-01"
    assert ph_detail["switch_port"] == "Gi1/0/15"
    assert ph_detail["poe_status"] == "up"

    # Verify /devices UI & /devices/export Excel include Switch / Port
    for view_mode in ("cards", "table"):
        ui_resp = client.get(f"/devices?view={view_mode}&q=Gi1/0/14")
        assert ui_resp.status_code == 200
        assert "Switch / Port" in ui_resp.text
        assert "Sync Switch Ports" in ui_resp.text
        assert "SW-FL2-01 — Gi1/0/14" in ui_resp.text

    xlsx_resp = client.get("/devices/export?q=Gi1/0/14")
    assert xlsx_resp.status_code == 200
    wb = load_workbook(io.BytesIO(xlsx_resp.content))
    headers = [c.value for c in wb.active[1]]
    assert "Switch / Port" in headers
    assert "Switch VLAN" in headers
    assert "Port Last Seen" in headers
    sw_col = headers.index("Switch / Port") + 1
    assert wb.active.cell(row=2, column=sw_col).value == "SW-FL2-01 — Gi1/0/14"
