import io
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest
from fastapi.testclient import TestClient
from openpyxl import load_workbook


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    tmp_dir = tmp_path_factory.mktemp("nettrack_test")
    db_path = tmp_dir / "test_nettrack.db"
    os.environ["DATABASE_URL"] = f"sqlite:///{db_path.as_posix()}"
    os.environ["AUTO_SEED"] = "true"
    os.environ["DISABLE_TELEGRAM_POLLING"] = "true"

    from app.main import app

    with TestClient(app) as c:
        yield c


def test_security_fernet_and_oui(client: TestClient):
    from app.scanner import lookup_oui_vendor
    from app.security import decrypt_secret, encrypt_secret

    assert lookup_oui_vendor("14:FE:B5:3C:4D:01") == "Dell"
    assert lookup_oui_vendor("00-1B-D5-11-22-01") == "Cisco"

    cipher = encrypt_secret("AdminP@ss2026!")
    assert cipher and cipher != "AdminP@ss2026!"
    assert decrypt_secret(cipher) == "AdminP@ss2026!"


def test_dashboard_and_root_routes(client: TestClient):
    for path in ("/", "/dashboard"):
        resp = client.get(path)
        assert resp.status_code == 200
        body = resp.text
        assert "IT Infrastructure Overview" in body
        assert "Copy Client Portal Link" in body
        assert "Full Admin Spec Extraction" in body
        assert "TCK-1001" in body


def test_client_submit_ticket_portal_and_autodetect(client: TestClient):
    # Simulate a request from known device FIN-WS-01 (192.168.10.15) via X-Forwarded-For
    get_resp = client.get("/submit-ticket", headers={"X-Forwarded-For": "192.168.10.15"})
    assert get_resp.status_code == 200
    assert "192.168.10.15" in get_resp.text
    assert "FIN-WS-01" in get_resp.text
    assert "VLAN 10 - Corporate-LAN" in get_resp.text
    # Ensure admin sidebar is NOT exposed on standalone portal
    assert "Credentials Vault" not in get_resp.text

    post_resp = client.post(
        "/submit-ticket",
        headers={"X-Forwarded-For": "192.168.10.15"},
        data={
            "requester_name": "Jordan Taylor",
            "department": "Other",
            "department_custom": "Radiology Lab",
            "category": "PC Slow / Hardware",
            "urgency": "Urgent",
            "description": "Workstation freezing when opening imaging software.\nHappened twice today.",
        },
    )
    assert post_resp.status_code == 200
    assert "Ticket Received!" in post_resp.text
    match = re.search(r"TCK-\d+", post_resp.text)
    assert match is not None
    created_code = match.group(0)
    assert "Radiology Lab" in post_resp.text

    # Confirm the submitted ticket appears in Admin Inbox & auto-refresh queue partial
    queue_resp = client.get("/tickets/queue?tab=critical_high")
    assert queue_resp.status_code == 200
    assert created_code in queue_resp.text
    assert "Jordan Taylor" in queue_resp.text
    assert "Radiology Lab" in queue_resp.text

    # Clean up the test ticket so seeded counts stay deterministic
    inbox = client.get(f"/tickets?q={created_code}")
    del_match = re.search(r"/tickets/(\d+)/delete", inbox.text)
    assert del_match is not None
    client.post(f"/tickets/{del_match.group(1)}/delete", follow_redirects=False)


def test_tickets_inbox_tabs_drawer_inline_status_and_excel(client: TestClient):
    for tab in ("all", "open", "in_progress", "critical_high", "resolved"):
        resp = client.get(f"/tickets?tab={tab}")
        assert resp.status_code == 200

    inbox = client.get("/tickets")
    assert "TCK-1001" in inbox.text and "TCK-1004" in inbox.text
    t_id = int(re.search(r"/tickets/(\d+)/drawer", inbox.text).group(1))

    drawer = client.get(f"/tickets/{t_id}/drawer")
    assert drawer.status_code == 200
    assert "Technician Activity Log" in drawer.text
    assert "Export to Excel" in drawer.text

    status_resp = client.post(f"/tickets/{t_id}/status", data={"status": "In Progress"})
    assert status_resp.status_code == 200
    assert "hx-trigger" in {k.lower() for k in status_resp.headers.keys()}

    xlsx_resp = client.get("/tickets/export")
    assert xlsx_resp.status_code == 200
    wb = load_workbook(io.BytesIO(xlsx_resp.content))
    headers = [c.value for c in wb.active[1]]
    assert "Department" in headers and "Ticket ID" in headers
    assert wb.active.max_row >= 5


def test_devices_vlans_vault_settings_shortcut_and_exports(client: TestClient):
    # Global instant search
    search_resp = client.get("/api/search?q=DLR650M88Q")
    assert search_resp.status_code == 200 and "APP-SRV-01" in search_resp.text

    # Devices & Excel export
    dev_resp = client.get("/devices")
    assert dev_resp.status_code == 200
    dev_id = int(re.search(r"/devices/(\d+)/drawer", dev_resp.text).group(1))

    drawer_resp = client.get(f"/devices/{dev_id}/drawer")
    assert drawer_resp.status_code == 200 and "Re-Scan Specs" in drawer_resp.text

    rdp_resp = client.get(f"/devices/{dev_id}/rdp")
    assert rdp_resp.status_code == 200 and "full address:s:" in rdp_resp.text

    dev_xlsx = client.get("/devices/export")
    assert dev_xlsx.status_code == 200
    assert load_workbook(io.BytesIO(dev_xlsx.content)).active.max_row >= 7

    # VLANs & VLAN Excel export
    vlan_resp = client.get("/vlans")
    assert vlan_resp.status_code == 200 and "Full Admin Spec Extraction" in vlan_resp.text
    v_match = re.search(r"/vlans/(\d+)/export", vlan_resp.text)
    assert v_match is not None
    vlan_xlsx = client.get(f"/vlans/{v_match.group(1)}/export")
    assert vlan_xlsx.status_code == 200

    # Credentials Vault (never expose plaintext)
    vault_resp = client.get("/vault")
    assert vault_resp.status_code == 200
    assert "Fernet Encryption Active" in vault_resp.text
    assert "DemoVlan10!Pass" not in vault_resp.text

    # Settings & Windows .url shortcut download
    settings_resp = client.get("/settings")
    assert settings_resp.status_code == 200
    assert "Download .url Shortcut" in settings_resp.text
    assert "Enable-PSRemoting -Force" in settings_resp.text

    shortcut_resp = client.get("/settings/client-shortcut?host=192.168.10.5")
    assert shortcut_resp.status_code == 200
    assert "[InternetShortcut]" in shortcut_resp.text
    assert "URL=http://192.168.10.5:8008/submit-ticket" in shortcut_resp.text


def test_global_vault_and_universal_agent_checkin(client: TestClient):
    # Save Global Primary, Local Fallbacks & Switch SSH credentials
    save_resp = client.post(
        "/vault/global",
        data={
            "global_primary_user": "administrator@DHEBH.LOCAL",
            "global_primary_password": "GlobalSecret123!",
            "global_secondary_user": "Administrator",
            "global_secondary_password": "LocalFallback456!",
            "global_slot3_user": "itadmin",
            "global_slot3_password": "DeptLocal789!",
            "global_slot5_user": "netadmin",
            "global_slot5_password": "SwitchPass999!",
        },
        follow_redirects=True,
    )
    assert save_resp.status_code == 200
    assert "administrator@DHEBH.LOCAL" in save_resp.text
    assert "itadmin" in save_resp.text
    assert "netadmin" in save_resp.text
    assert "GlobalSecret123!" not in save_resp.text
    assert "LocalFallback456!" not in save_resp.text
    assert "DeptLocal789!" not in save_resp.text
    assert "SwitchPass999!" not in save_resp.text

    # Download Universal Agent Script
    script_resp = client.get("/settings/agent-script?host=192.168.10.58")
    assert script_resp.status_code == 200
    assert "http://192.168.10.58:8008/api/agent/checkin" in script_resp.text
    assert "Win32_ComputerSystem" in script_resp.text

    # Universal Agent Check-In (zero password, auto-links VLAN 10)
    checkin_resp = client.post(
        "/api/agent/checkin",
        json={
            "hostname": "ACC-99.DHEBH.LOCAL",
            "ip_address": "192.168.10.99",
            "mac_address": "14-FE-B5-AA-BB-CC",
            "domain_workgroup": "DHEBH.LOCAL",
            "os_firmware": "Microsoft Windows 11 Pro",
            "os_build": "22631",
            "manufacturer": "Dell Inc.",
            "model": "OptiPlex 7010",
            "serial_number": "DL99AGENT",
            "cpu_model": "Intel Core i7-13700",
            "cpu_cores": 16,
            "ram_gb": 16.0,
            "storage_total_gb": 512.0,
            "storage_free_gb": 240.5,
            "disk_details": "C: 240.5/512.0 GB free",
            "logged_in_user": "DHEBH\\sara.ali",
            "uptime": "2d 4h 12m",
        },
    )
    assert checkin_resp.status_code == 200
    data = checkin_resp.json()
    assert data["ok"] is True
    assert data["hostname"] == "ACC-99.DHEBH.LOCAL"
    assert data["ip_address"] == "192.168.10.99"

    # Confirm the checked-in device appears in inventory with Agent Push specs
    drawer_resp = client.get(f"/devices/{data['device_id']}/drawer")
    assert drawer_resp.status_code == 200
    assert "Agent Push" in drawer_resp.text
    assert "OptiPlex 7010" in drawer_resp.text
    assert "DHEBH\\sara.ali" in drawer_resp.text

    # Confirm Scan All VLANs buttons and status route work cleanly
    dash = client.get("/dashboard")
    assert dash.status_code == 200 and "Scan All VLANs" in dash.text
    assert "14-Column Data Coverage" in dash.text
    vlans_page = client.get("/vlans")
    assert vlans_page.status_code == 200 and "Scan All VLANs" in vlans_page.text
    status_resp = client.get("/vlans/scan-all/status?compact=1")
    assert status_resp.status_code == 200

    # Confirm 14-Column Spreadsheet view, completeness filters, 1-click .bat installer & deduplicate
    sheet_resp = client.get("/devices?view=table&completeness=full")
    assert sheet_resp.status_code == 200
    assert "14-Column Sheet" in sheet_resp.text
    assert "Last Logged-in User" in sheet_resp.text

    bat_resp = client.get("/settings/agent-installer?host=192.168.10.58")
    assert bat_resp.status_code == 200
    assert "NetTrack_Inventory_Agent.ps1" in bat_resp.text
    assert "-Install" in bat_resp.text

    dedup_resp = client.post("/devices/deduplicate", follow_redirects=True)
    assert dedup_resp.status_code == 200

    # Confirm Excel workbook includes both All Network Assets and VLAN Summary sheets
    xlsx_resp = client.get("/devices/export")
    wb = load_workbook(io.BytesIO(xlsx_resp.content))
    assert "All Network Assets" in wb.sheetnames
    assert "VLAN Summary" in wb.sheetnames

    # Confirm expanded OUI table and Windows build fingerprinting
    from app.scanner import lookup_oui_vendor
    from app.inventory_collector import _map_windows_build

    assert lookup_oui_vendor("70:B5:E8:3E:C1:56") == "Dell"
    assert lookup_oui_vendor("D8:9D:67:1E:0B:EC") == "HP / HPE"
    assert lookup_oui_vendor("0C:27:24:F7:9B:40") == "Cisco"
    os_name, dev_type = _map_windows_build(10, 0, 26100, "ACC-4.DHEBH.LOCAL")
    assert "Windows 11" in os_name and dev_type == "PC"
    srv_name, srv_type = _map_windows_build(10, 0, 17763, "DRHAPROADDC01.DHEBH.LOCAL")
    assert "Server 2019" in srv_name and srv_type == "Server"


def test_enterprise_upgrades_kb_qr_sla_uploads_software_events_snmp(client):
    from app.database import SessionLocal
    from app.models import Device, KBArticle, Ticket
    from app.snmp_probe import _encode_oid, _decode_oid, _build_snmp_packet

    # 1. Knowledge Base: seeded articles + create + delete
    kb_resp = client.get("/kb")
    assert kb_resp.status_code == 200
    assert "IT Knowledge Base" in kb_resp.text
    assert "Xerox" in kb_resp.text or "Printer" in kb_resp.text

    create_kb = client.post(
        "/kb",
        data={
            "title": "Test Runbook: Reset NIC Adapter",
            "category": "Network / Internet",
            "symptoms": "No LAN connectivity on desktop",
            "solution": "1. Disable Ethernet\n2. Enable Ethernet\n3. ipconfig /renew",
        },
        follow_redirects=True,
    )
    assert create_kb.status_code == 200
    assert "Test Runbook: Reset NIC Adapter" in create_kb.text

    db = SessionLocal()
    try:
        kb_art = db.query(KBArticle).filter(KBArticle.title == "Test Runbook: Reset NIC Adapter").first()
        assert kb_art is not None
        kb_art_id = kb_art.id
    finally:
        db.close()

    del_kb = client.post(f"/kb/{kb_art_id}/delete", follow_redirects=True)
    assert del_kb.status_code == 200
    assert "Deleted KB article" in del_kb.text
    kb_after = client.get("/kb")
    assert kb_after.status_code == 200
    assert "Test Runbook: Reset NIC Adapter" not in kb_after.text

    # 2. Agent check-in with Installed Software + Change History + Asset Lifecycle + QR Label
    agent_v1 = client.post(
        "/api/agent/checkin",
        json={
            "hostname": "LAB-PC-99",
            "ip_address": "192.168.10.199",
            "mac_address": "70:B5:E8:11:22:33",
            "os_firmware": "Microsoft Windows 11 Pro",
            "manufacturer": "Dell Inc.",
            "model": "OptiPlex 7010",
            "serial_number": "SN-LAB-99",
            "cpu_model": "Intel Core i7-13700",
            "cpu_cores": 16,
            "ram_gb": 16.0,
            "storage_total_gb": 500.0,
            "storage_free_gb": 40.0,  # <15% free -> triggers low disk alert & event
            "logged_in_user": "DHEBH\\nurse01",
            "installed_software": [
                {"name": "Google Chrome", "version": "130.0.1", "publisher": "Google LLC"},
                {"name": "Microsoft Office LTSC", "version": "16.0", "publisher": "Microsoft"},
            ],
        },
    )
    assert agent_v1.status_code == 200
    dev_id = agent_v1.json()["device_id"]

    # Second check-in changes user and RAM to trigger DeviceEvent history entries
    agent_v2 = client.post(
        "/api/agent/checkin",
        json={
            "hostname": "LAB-PC-99",
            "ip_address": "192.168.10.199",
            "ram_gb": 32.0,
            "logged_in_user": "DHEBH\\doctor02",
        },
    )
    assert agent_v2.status_code == 200

    # Save asset lifecycle fields via edit route
    edit_resp = client.post(
        f"/devices/{dev_id}/edit",
        data={
            "hostname": "LAB-PC-99",
            "device_type": "PC",
            "ip_address": "192.168.10.199",
            "status": "Online",
            "asset_tag": "HOSP-PC-099",
            "purchase_date": "2024-03-15",
            "warranty_expiry": "2027-03-15",
        },
        follow_redirects=True,
    )
    assert edit_resp.status_code == 200
    assert "HOSP-PC-099" in edit_resp.text

    # Inspect Device Drawer for Software, Change History Timeline, Asset Tag, and QR Label link
    drawer_resp = client.get(f"/devices/{dev_id}/drawer")
    assert drawer_resp.status_code == 200
    assert "Installed Applications (2)" in drawer_resp.text
    assert "Google Chrome" in drawer_resp.text
    assert "Change History Timeline" in drawer_resp.text
    assert "HOSP-PC-099" in drawer_resp.text
    assert f"/devices/{dev_id}/label" in drawer_resp.text

    # Printable QR Asset Label
    label_resp = client.get(f"/devices/{dev_id}/label")
    assert label_resp.status_code == 200
    assert "<svg" in label_resp.text
    assert "HOSP-PC-099" in label_resp.text
    assert f"/submit-ticket?device_id={dev_id}" in label_resp.text

    # Dashboard shows Proactive Health Alerts (Low Disk) and Recent Fleet Change History
    dash_resp = client.get("/dashboard")
    assert dash_resp.status_code == 200
    assert "Proactive Health Alerts" in dash_resp.text
    assert "Low Disk" in dash_resp.text
    assert "Recent Fleet Change History" in dash_resp.text

    # 3. QR-Linked Client Ticket + Screenshot Upload + SLA Timer
    qr_portal = client.get(f"/submit-ticket?device_id={dev_id}")
    assert qr_portal.status_code == 200
    assert f'value="{dev_id}"' in qr_portal.text
    assert "LAB-PC-99" in qr_portal.text

    tiny_png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x90wS\xde"
    submit_resp = client.post(
        "/submit-ticket",
        data={
            "requester_name": "Dr. Tariq",
            "department": "Clinical/Medical",
            "category": "PC Slow / Hardware",
            "urgency": "Urgent",
            "description": "Screen freezes when opening lab viewer.",
            "device_id": str(dev_id),
        },
        files={"attachment": ("error_screen.png", tiny_png, "image/png")},
    )
    assert submit_resp.status_code == 200
    assert "Ticket Received!" in submit_resp.text

    db = SessionLocal()
    try:
        tkt = db.query(Ticket).filter(Ticket.requester == "Dr. Tariq").first()
        assert tkt is not None
        assert tkt.source == "QR Asset Label"
        assert tkt.attachment_filename and tkt.attachment_filename.endswith(".png")
        tkt_id = tkt.id
        att_name = tkt.attachment_filename
    finally:
        db.close()

    # Upload retrieval + path traversal block
    up_ok = client.get(f"/uploads/{att_name}")
    assert up_ok.status_code == 200
    assert up_ok.content == tiny_png
    assert client.get("/uploads/nonexistent.exe").status_code == 404

    # Ticket Drawer shows SLA badge, screenshot preview, and KB quick link
    t_drawer = client.get(f"/tickets/{tkt_id}/drawer")
    assert t_drawer.status_code == 200
    assert "SLA:" in t_drawer.text
    assert f"/uploads/{att_name}" in t_drawer.text
    assert "Search Knowledge Base" in t_drawer.text

    # Clean up test uploaded PNG from data/uploads
    from app.main import UPLOADS_DIR
    (UPLOADS_DIR / att_name).unlink(missing_ok=True)

    # 4. Settings: SNMP communities & Auto-Scan schedule
    set_resp = client.post(
        "/settings",
        data={
            "scan_concurrency": "48",
            "default_winrm_port": "5985",
            "default_ssh_port": "22",
            "snmp_communities": "public, hosp_ro",
            "auto_scan_interval_minutes": "30",
        },
        follow_redirects=True,
    )
    assert set_resp.status_code == 200
    assert "public, hosp_ro" in set_resp.text

    # 5. Pure-Python SNMPv2c BER OID & PDU encoding check
    sample_oid = "1.3.6.1.2.1.1.1.0"
    enc_oid = _encode_oid(sample_oid)
    assert _decode_oid(enc_oid[2:]) == sample_oid
    pdu = _build_snmp_packet(0xA0, 42, "public", [sample_oid])
    assert pdu[0] == 0x30 and b"public" in pdu


def test_admin_auth_notifications_backups_and_switch_ports(client):
    import json
    import zipfile
    from app.database import SessionLocal
    from app.models import AppSetting, Device
    from app.notifications import _should_send
    from app.snmp_probe import _oid_tail_to_mac

    # 1. SNMP Switch Port OID-tail-to-MAC parser & device switch_port UI/search
    assert _oid_tail_to_mac("1.3.6.1.2.1.17.4.3.1.2.112.181.232.62.193.86") == "70:B5:E8:3E:C1:56"
    assert _oid_tail_to_mac("1.3.6.1.2.1.17.4.3.1.2.0.0.0.0.0.0") is None

    db = SessionLocal()
    try:
        dev = db.query(Device).first()
        assert dev is not None
        dev_id = dev.id
        dev_host = dev.hostname
        dev_ip = dev.ip_address
        dev_type = dev.device_type
    finally:
        db.close()

    edit_sw = client.post(
        f"/devices/{dev_id}/edit",
        data={
            "hostname": dev_host,
            "device_type": dev_type,
            "ip_address": dev_ip,
            "status": "Online",
            "switch_name": "C-1F-C1-SW1",
            "switch_port": "Gi1/0/14",
        },
        follow_redirects=True,
    )
    assert edit_sw.status_code == 200
    assert "Gi1/0/14" in edit_sw.text

    drawer = client.get(f"/devices/{dev_id}/drawer")
    assert drawer.status_code == 200
    assert "C-1F-C1-SW1" in drawer.text and "Gi1/0/14" in drawer.text

    srch = client.get("/api/search?q=Gi1/0/14")
    assert srch.status_code == 200
    assert dev_host in srch.text

    # 2. Automated online SQLite + Vault ZIP backup, download, manifest validation, and delete
    cfg_bak = client.post(
        "/settings/backups/config",
        data={
            "auto_backup_enabled": "on",
            "backup_retention_count": "5",
            "backup_secondary_dir": "",
        },
        follow_redirects=True,
    )
    assert cfg_bak.status_code == 200

    mk_bak = client.post("/settings/backups/create", follow_redirects=True)
    assert mk_bak.status_code == 200
    assert "NetTrack_Backup_" in mk_bak.text

    from app.backup_manager import list_backups
    baks = list_backups()
    assert len(baks) >= 1
    bak_name = baks[0]["filename"]

    dl_bak = client.get(f"/settings/backups/{bak_name}")
    assert dl_bak.status_code == 200
    with zipfile.ZipFile(io.BytesIO(dl_bak.content)) as zf:
        names = set(zf.namelist())
        assert "nettrack.db" in names
        assert "backup_manifest.json" in names
        manifest = json.loads(zf.read("backup_manifest.json").decode("utf-8"))
        assert manifest["app"] == "NetTrack"
        assert manifest["counts"]["devices"] >= 1

    del_bak = client.post(f"/settings/backups/{bak_name}/delete", follow_redirects=True)
    assert del_bak.status_code == 200
    assert "Deleted backup archive" in del_bak.text

    # 3. External Push Notification channel settings (Fernet encryption + cooldown)
    notif_resp = client.post(
        "/settings/notifications",
        data={
            "notify_webhook_url": "https://example.invalid/webhook",
            "notify_telegram_chat_id": "-100999888",
            "notify_telegram_token": "123456:TEST_SECRET_TOKEN",
            "notify_smtp_host": "smtp.example.invalid",
            "notify_smtp_port": "587",
            "notify_smtp_user": "alerts@example.invalid",
            "notify_smtp_pass": "SmtpSecret!123",
            "notify_smtp_from": "nettrack@example.invalid",
            "notify_smtp_to": "it@example.invalid",
            "notify_smtp_tls": "on",
            "notify_on_offline": "on",
            "notify_on_low_disk": "on",
            "notify_on_low_toner": "on",
            "notify_on_urgent_ticket": "on",
        },
        follow_redirects=True,
    )
    assert notif_resp.status_code == 200
    assert "Active" in notif_resp.text

    db = SessionLocal()
    try:
        tg_row = db.query(AppSetting).filter(AppSetting.key == "notify_telegram_token_enc").first()
        smtp_row = db.query(AppSetting).filter(AppSetting.key == "notify_smtp_pass_enc").first()
        assert tg_row and "TEST_SECRET_TOKEN" not in tg_row.value
        assert smtp_row and "SmtpSecret!123" not in smtp_row.value
    finally:
        db.close()

    assert _should_send("pytest:unique_alert_1", cooldown_seconds=60) is True
    assert _should_send("pytest:unique_alert_1", cooldown_seconds=60) is False

    # 4. Optional IT Admin Login Protection (while keeping Client Portal & Agent public)
    en_auth = client.post(
        "/settings/admin-auth",
        data={
            "action": "enable",
            "admin_username": "itadmin",
            "admin_password": "StrongITPass#2026",
            "confirm_password": "StrongITPass#2026",
        },
        follow_redirects=True,
    )
    assert en_auth.status_code == 200
    assert "IT Admin Login enabled" in en_auth.text

    # Clear cookie -> admin console must redirect to /login, while public endpoints stay open!
    client.cookies.clear()
    locked_dash = client.get("/dashboard", follow_redirects=False)
    assert locked_dash.status_code == 303
    assert "/login" in locked_dash.headers["location"]

    locked_vault = client.get("/vault", follow_redirects=False)
    assert locked_vault.status_code == 303

    # Employee ticket portal, brand static logos & agent check-in must STILL be accessible without login
    assert client.get("/submit-ticket").status_code == 200
    assert client.get("/static/brand/logo_mark.png").status_code == 200
    assert client.get("/static/brand/logo_full.png").status_code == 200
    assert client.get("/static/brand/favicon.png").status_code == 200
    assert client.post(
        "/api/agent/checkin",
        json={"hostname": "PUBLIC-AGENT-PC", "ip_address": "192.168.10.222"},
    ).status_code == 200

    # Wrong password -> 401
    bad_login = client.post(
        "/login",
        data={"username": "itadmin", "password": "WrongPassword", "next_url": "/dashboard"},
        follow_redirects=False,
    )
    assert bad_login.status_code == 401
    assert "Invalid IT staff username or password" in bad_login.text

    # Correct password -> 303 to /dashboard + unlocks console
    good_login = client.post(
        "/login",
        data={"username": "itadmin", "password": "StrongITPass#2026", "next_url": "/dashboard"},
        follow_redirects=True,
    )
    assert good_login.status_code == 200
    assert "IT Infrastructure Overview" in good_login.text
    assert client.get("/vault").status_code == 200

    # Disable login lock cleanly
    dis_auth = client.post(
        "/settings/admin-auth",
        data={"action": "disable"},
        follow_redirects=True,
    )
    assert dis_auth.status_code == 200
    assert "Open on LAN" in dis_auth.text


def test_live_remote_screen_websocket_relay_and_scripts(client):
    import struct
    from app.database import SessionLocal
    from app.main import _get_or_create_remote_token
    from app.models import Device

    # 1. Agent script & .bat installer endpoints
    ps1_resp = client.get("/settings/remote-agent-script?host=192.168.10.58")
    assert ps1_resp.status_code == 200
    assert "NetTrackRemoteEngine" in ps1_resp.text
    assert "ClientWebSocket" in ps1_resp.text
    assert "ws://192.168.10.58:" in ps1_resp.text

    bat_resp = client.get("/settings/remote-agent-installer?host=192.168.10.58")
    assert bat_resp.status_code == 200
    assert "NetTrack_Remote_Agent.ps1" in bat_resp.text
    assert "-Install" in bat_resp.text

    # 2. Remote consent policy toggle
    cfg = client.post(
        "/settings/remote-config",
        data={"remote_require_consent": "on"},
        follow_redirects=True,
    )
    assert cfg.status_code == 200
    assert "Live Remote Screen policy saved" in cfg.text
    # Turn consent back off for automatic test stream
    client.post("/settings/remote-config", data={}, follow_redirects=True)

    db = SessionLocal()
    try:
        token = _get_or_create_remote_token(db)
    finally:
        db.close()

    # 3. Live WebSocket relay: Agent <-> Hub <-> Viewer + View-Only enforcement
    with client.websocket_connect(
        f"/ws/remote/agent?hostname=REM-TEST-PC&ip=192.168.10.215&user=DHEBH%5Cali&token={token}"
    ) as agent_ws:
        online_resp = client.get("/api/remote/online")
        assert online_resp.status_code == 200
        agents = online_resp.json()["agents"]
        matched = [a for a in agents if a["hostname"] == "REM-TEST-PC"]
        assert len(matched) == 1
        rem_dev_id = matched[0]["device_id"]

        # Viewer page renders canvas
        page = client.get(f"/devices/{rem_dev_id}/remote")
        assert page.status_code == 200
        assert 'id="remote-canvas"' in page.text
        assert "REM-TEST-PC" in page.text

        with client.websocket_connect(f"/ws/remote/viewer/{rem_dev_id}?fps=8&quality=60&scale=0.75") as viewer_ws:
            # Viewer gets agent_online, agent gets start command
            v_msg = viewer_ws.receive_json()
            assert v_msg["type"] == "agent_online"
            assert v_msg["hostname"] == "REM-TEST-PC"

            a_start = agent_ws.receive_json()
            assert a_start["type"] == "start"
            assert a_start["fps"] == 8

            # Agent sends binary JPEG frame -> Viewer receives identical bytes
            fake_frame = struct.pack("<HHHH", 1280, 720, 0, 1) + b"\xff\xd8\xff\xe0FAKEJPEG\xff\xd9"
            agent_ws.send_bytes(fake_frame)
            received_frame = viewer_ws.receive_bytes()
            assert received_frame == fake_frame

            # Viewer sends mouse_move -> Agent receives it
            viewer_ws.send_json({"type": "mouse_move", "x": 0.42, "y": 0.33})
            a_move = agent_ws.receive_json()
            assert a_move["type"] == "mouse_move" and a_move["x"] == 0.42

            # Switch to View-Only -> mouse_down must be dropped; set_quality must still pass
            viewer_ws.send_json({"type": "set_view_only", "view_only": True})
            viewer_ws.send_json({"type": "mouse_down", "x": 0.5, "y": 0.5, "button": "left"})
            viewer_ws.send_json({"type": "set_quality", "fps": 6, "quality": 50, "scale": 0.65})
            a_next = agent_ws.receive_json()
            assert a_next["type"] == "set_quality"

        # After viewer closes, agent receives stop command
        a_stop = agent_ws.receive_json()
        assert a_stop["type"] == "stop"


def test_multi_user_staff_accounts_rbac_and_revocation(client):
    from app.database import SessionLocal
    from app.models import StaffUser, Ticket

    # 1. Create an Admin and a Technician via /users
    assert client.get("/users").status_code == 200
    r_adm = client.post(
        "/users",
        data={
            "username": "chief_admin",
            "full_name": "Chief IT Admin",
            "role": "Admin",
            "password": "AdminPassword#99",
            "confirm_password": "AdminPassword#99",
        },
        follow_redirects=True,
    )
    assert r_adm.status_code == 200 and "chief_admin" in r_adm.text

    r_tech = client.post(
        "/users",
        data={
            "username": "sara_tech",
            "full_name": "Sara Al-Harbi",
            "role": "Technician",
            "password": "TechPassword#99",
            "confirm_password": "TechPassword#99",
        },
        follow_redirects=True,
    )
    assert r_tech.status_code == 200 and "sara_tech" in r_tech.text

    # Enable multi-user login lock
    en = client.post("/users/toggle-auth", data={"enable": "true"}, follow_redirects=True)
    assert en.status_code == 200 and "Active (Protected)" in en.text

    # 2. Sign in as Technician sara_tech
    client.cookies.clear()
    tech_login = client.post(
        "/login",
        data={"username": "sara_tech", "password": "TechPassword#99", "next_url": "/dashboard"},
        follow_redirects=True,
    )
    assert tech_login.status_code == 200
    assert "Sara Al-Harbi" in tech_login.text
    assert "Credentials Vault" not in tech_login.text  # hidden in sidebar for Technician

    # Technician CAN use daily IT tools
    assert client.get("/devices").status_code == 200
    assert client.get("/tickets").status_code == 200
    assert client.get("/kb").status_code == 200

    # Technician CANNOT access Admin-only sections (/vault, /users, /settings)
    for admin_path in ("/vault", "/users", "/settings"):
        blocked = client.get(admin_path, follow_redirects=False)
        assert blocked.status_code == 303
        assert "/dashboard" in blocked.headers["location"]

    # Technician CAN change own password
    pw_chg = client.post(
        "/users/me/password",
        data={
            "current_password": "TechPassword#99",
            "new_password": "NewTechPass#2026",
            "confirm_password": "NewTechPass#2026",
        },
        follow_redirects=True,
    )
    assert pw_chg.status_code == 200 and "Your password has been updated" in pw_chg.text

    # Technician ticket update logs their real name in Activity Log
    db = SessionLocal()
    try:
        tkt = db.query(Ticket).first()
        tkt_id = tkt.id
        sara_id = db.query(StaffUser).filter(StaffUser.username == "sara_tech").first().id
    finally:
        db.close()

    t_upd = client.post(
        f"/tickets/{tkt_id}/update",
        data={
            "status": "In Progress",
            "priority": "High",
            "category": "Hardware",
            "technician_notes": "Checking PC",
            "activity_note": "Investigating fan noise on site",
        },
        headers={"HX-Request": "true"},
    )
    assert t_upd.status_code == 200
    assert "Sara Al-Harbi (sara_tech)" in t_upd.text

    # Save sara's active cookie to prove instant revocation later
    sara_cookie = client.cookies.get("nettrack_session")
    assert sara_cookie

    # 3. Sign in as Admin chief_admin -> full access + disable sara_tech
    client.cookies.clear()
    adm_login = client.post(
        "/login",
        data={"username": "chief_admin", "password": "AdminPassword#99", "next_url": "/users"},
        follow_redirects=True,
    )
    assert adm_login.status_code == 200
    assert "IT Staff Accounts" in adm_login.text
    assert client.get("/vault").status_code == 200

    # Disable sara_tech
    dis_sara = client.post(
        f"/users/{sara_id}/edit",
        data={"full_name": "Sara Al-Harbi", "role": "Technician"},  # is_active omitted -> False
        follow_redirects=True,
    )
    assert dis_sara.status_code == 200 and "Disabled" in dis_sara.text

    # Old cookie for disabled sara_tech is immediately revoked!
    client.cookies.clear()
    client.cookies.set("nettrack_session", sara_cookie)
    revoked = client.get("/dashboard", follow_redirects=False)
    assert revoked.status_code == 303 and "/login" in revoked.headers["location"]

    # Disabled user cannot log back in (403)
    denied = client.post(
        "/login",
        data={"username": "sara_tech", "password": "NewTechPass#2026", "next_url": "/dashboard"},
        follow_redirects=False,
    )
    assert denied.status_code == 403 and "disabled" in denied.text.lower()

    # Re-login as Admin and turn off auth cleanly
    client.post(
        "/login",
        data={"username": "chief_admin", "password": "AdminPassword#99", "next_url": "/users"},
        follow_redirects=True,
    )
    off = client.post("/users/toggle-auth", data={"enable": "false"}, follow_redirects=True)
    assert off.status_code == 200 and "Unlocked" in off.text


def test_two_way_telegram_bot_ticket_creation_and_commands(client):
    from app.database import SessionLocal
    from app.models import Device, Ticket
    from app.telegram_bot import process_telegram_message

    db = SessionLocal()
    try:
        dev = db.query(Device).first()
        settings = {
            "notify_telegram_chat_id": "-100555777",
            "telegram_allow_public_tickets": "true",
        }

        # 1. /help echoes exact Chat ID
        reply, fwd = process_telegram_message(
            db, settings,
            {"chat": {"id": 998877}, "from": {"first_name": "Ali"}, "text": "/help"},
        )
        assert "998877" in reply and "/ticket" in reply
        assert fwd is None

        # 2. Employee submits /ticket mentioning device IP -> creates real Ticket & forwards alert to IT group
        reply, fwd = process_telegram_message(
            db, settings,
            {
                "chat": {"id": 998877},
                "from": {"first_name": "Nora", "username": "nora_rx"},
                "text": f"/ticket Urgent printer error on {dev.ip_address} paper jammed",
            },
            server_url_base="http://192.168.10.58:8008",
        )
        assert "Ticket Created: TCK-" in reply
        assert dev.hostname in reply
        assert fwd is not None and "New Telegram Ticket" in fwd[0]

        tkt = db.query(Ticket).filter(Ticket.source == "Telegram Bot").order_by(Ticket.id.desc()).first()
        assert tkt is not None
        assert tkt.priority == "Urgent"
        assert tkt.category == "Printer / Peripheral"
        assert tkt.device_id == dev.id
        tcode = tkt.ticket_code

        # 3. Non-IT user is blocked from /status and /resolve
        r_block, _ = process_telegram_message(
            db, settings,
            {"chat": {"id": 998877}, "from": {"first_name": "Nora"}, "text": "/status"},
        )
        assert "restricted" in r_block.lower()

        # 4. Authorized IT group runs /tickets, /status, /progress, and /resolve
        r_list, _ = process_telegram_message(
            db, settings,
            {"chat": {"id": -100555777}, "from": {"first_name": "Admin"}, "text": "/tickets"},
        )
        assert tcode in r_list

        r_stat, _ = process_telegram_message(
            db, settings,
            {"chat": {"id": -100555777}, "from": {"first_name": "Admin"}, "text": "/status"},
        )
        assert "Live Fleet Status" in r_stat

        r_prog, _ = process_telegram_message(
            db, settings,
            {"chat": {"id": -100555777}, "from": {"first_name": "Admin"}, "text": f"/progress {tcode} On my way"},
        )
        assert "In Progress" in r_prog

        r_res, _ = process_telegram_message(
            db, settings,
            {"chat": {"id": -100555777}, "from": {"first_name": "Admin"}, "text": f"/resolve {tcode} Cleared jam"},
        )
        assert "Resolved" in r_res
        db.refresh(tkt)
        assert tkt.status == "Resolved"
        assert "Cleared jam" in (tkt.technician_notes or "")
    finally:
        db.close()


def test_topology_map_and_security_ssl_audit(client):
    import json
    from datetime import datetime, timedelta, timezone
    from app.database import SessionLocal
    from app.models import Device
    from app.security_audit import evaluate_security_findings

    # 1. Pure security risk & SSL expiry evaluator checks
    risk_hi, f_hi = evaluate_security_findings([22, 23, 443], tls_version="TLSv1.0", ssl_days_left=-5, ssl_cert_expiry="2026-01-01")
    assert risk_hi == "High"
    assert any("Telnet" in x for x in f_hi)
    assert any("TLSv1.0" in x for x in f_hi)
    assert any("EXPIRED" in x for x in f_hi)

    risk_med, f_med = evaluate_security_findings([443], tls_version="TLSv1.3", ssl_days_left=12, ssl_cert_expiry="2026-12-28")
    assert risk_med == "Medium"
    assert any("expiring in 12" in x for x in f_med)

    risk_ok, f_ok = evaluate_security_findings([22, 443], tls_version="TLSv1.3", ssl_days_left=200)
    assert risk_ok == "Low" and f_ok == []

    # 2. Persist a sample risky/expiring SSL device and verify Dashboard, Drawer, and Topology API/UI
    db = SessionLocal()
    try:
        dev = db.query(Device).first()
        exp_soon = (datetime.now(timezone.utc) + timedelta(days=10)).strftime("%Y-%m-%d")
        dev.tls_version = "TLSv1.2"
        dev.ssl_cert_expiry = exp_soon
        dev.ssl_cert_issuer = "ALSAIQ Internal CA"
        dev.security_risk = "High"
        dev.security_findings = json.dumps(["Telnet (TCP 23) is open — sends admin credentials in plain text; disable and use SSH."])
        db.commit()
        dev_id = dev.id
    finally:
        db.close()

    topo_page = client.get("/topology")
    assert topo_page.status_code == 200
    assert "Network Topology &amp; Security Map" in topo_page.text

    topo_api = client.get("/api/topology")
    assert topo_api.status_code == 200
    payload = topo_api.json()
    assert len(payload["vlans"]) >= 1
    all_nodes = [n for v in payload["vlans"] for n in v["nodes"]]
    sample = next(n for n in all_nodes if n["id"] == dev_id)
    assert sample["security_risk"] == "High"
    assert sample["ssl_days_left"] is not None and sample["ssl_days_left"] <= 10

    drawer = client.get(f"/devices/{dev_id}/drawer")
    assert drawer.status_code == 200
    assert "Security Posture" in drawer.text
    assert "ALSAIQ Internal CA" in drawer.text
    assert "Telnet (TCP 23)" in drawer.text

    dash = client.get("/dashboard")
    assert dash.status_code == 200
    assert "SSL Expiring" in dash.text


def test_manager_ticket_dispatch_team_inline_and_bulk_assign(client):
    import io
    import json
    from openpyxl import load_workbook
    from app.database import SessionLocal
    from app.models import TeamMember, Ticket

    # 1. Seeded 4 IT team members appear in /tickets and /tickets/workload
    page = client.get("/tickets")
    assert page.status_code == 200
    for name in ("Hassen", "Ahmed", "Sara", "Khalid"):
        assert name in page.text
    assert "Unassigned Queue" in page.text
    assert "Manage IT Team" in page.text

    wl = client.get("/tickets/workload", headers={"HX-Request": "true"})
    assert wl.status_code == 200
    assert "Hassen" in wl.text
    assert 'hx-swap-oob="true"' in wl.text

    # 2. Team Member CRUD: create -> edit -> toggle -> delete
    r_add = client.post(
        "/team",
        data={
            "full_name": "Omar Al-Qahtani",
            "role_specialty": "Security Analyst",
            "email_or_ext": "omar@alsaiq.local • Ext 109",
            "telegram_chat_id": "5551234",
        },
        follow_redirects=True,
    )
    assert r_add.status_code == 200
    assert "Omar Al-Qahtani" in r_add.text

    db = SessionLocal()
    try:
        omar = db.query(TeamMember).filter(TeamMember.full_name == "Omar Al-Qahtani").first()
        hassen = db.query(TeamMember).filter(TeamMember.full_name == "Hassen").first()
        ahmed = db.query(TeamMember).filter(TeamMember.full_name == "Ahmed").first()
        sara = db.query(TeamMember).filter(TeamMember.full_name == "Sara").first()
        assert omar and hassen and ahmed and sara
        omar_id, hassen_id, ahmed_id, sara_id = omar.id, hassen.id, ahmed.id, sara.id
    finally:
        db.close()

    r_edit = client.post(
        f"/team/{omar_id}/edit",
        data={
            "full_name": "Omar Qahtani",
            "role_specialty": "Senior Security Analyst",
            "email_or_ext": "omar@alsaiq.local • Ext 110",
            "is_active": "on",
        },
        follow_redirects=True,
    )
    assert r_edit.status_code == 200 and "Senior Security Analyst" in r_edit.text

    r_tog = client.post(f"/team/{omar_id}/toggle", follow_redirects=True)
    assert r_tog.status_code == 200 and "deactivated" in r_tog.text

    r_del = client.post(f"/team/{omar_id}/delete", follow_redirects=True)
    assert r_del.status_code == 200 and "Removed IT team member" in r_del.text

    # 3. Create 2 unassigned incoming tickets for dispatch testing
    client.post(
        "/tickets",
        data={
            "title": "VLAN 10 switch port flapping on Finance PC",
            "requester": "Nasser",
            "department": "Finance",
            "category": "Network / Wi-Fi",
            "priority": "High",
            "description": "Intermittent link drops every 5 minutes.",
        },
        follow_redirects=True,
    )
    client.post(
        "/tickets",
        data={
            "title": "Printer offline on Reception desk",
            "requester": "Maha",
            "department": "Reception",
            "category": "Printer / Peripheral",
            "priority": "Medium",
            "description": "Queue stuck.",
        },
        follow_redirects=True,
    )

    db = SessionLocal()
    try:
        t1 = db.query(Ticket).filter(Ticket.title.ilike("%VLAN 10 switch port%")).first()
        t2 = db.query(Ticket).filter(Ticket.title.ilike("%Printer offline on Reception%")).first()
        assert t1 and t2
        t1_id, t2_id = t1.id, t2.id
        assert t1.assigned_to_id is None and t1.status == "Open"
    finally:
        db.close()

    # Verify Unassigned tab lists both
    un_page = client.get("/tickets?tab=unassigned")
    assert un_page.status_code == 200
    assert "VLAN 10 switch port flapping" in un_page.text

    # 4. Inline Manager Assignment (HTMX, no page reload) -> assigns to Hassen + auto-status Open -> Assigned
    r_assign = client.post(
        f"/tickets/{t1_id}/assign",
        data={"assigned_to_id": str(hassen_id), "auto_status": "1"},
        headers={"HX-Request": "true"},
    )
    assert r_assign.status_code == 200
    trig = json.loads(r_assign.headers["hx-trigger"])
    assert trig["refreshWorkload"] is True
    assert trig["refreshQueue"] is True
    assert "Hassen" in trig["toast"]["message"]

    db = SessionLocal()
    try:
        t1_ref = db.query(Ticket).filter(Ticket.id == t1_id).first()
        assert t1_ref.assigned_to_id == hassen_id
        assert t1_ref.assigned_at is not None
        assert t1_ref.status == "Assigned"
        assert any("Assigned to Hassen by" in e["action"] for e in t1_ref.activity_entries)
    finally:
        db.close()

    # 5. Slide-over Drawer Manager Dispatch controls: Reassign to Sara + Priority override + Manager Instruction
    r_upd = client.post(
        f"/tickets/{t1_id}/update",
        data={
            "assigned_to_id": str(sara_id),
            "status": "In Progress",
            "priority": "Critical",
            "category": "Network / Wi-Fi",
            "manager_instructions": "Check switch port on VLAN 10 first",
            "technician_notes": "Checking Gi1/0/14",
        },
        headers={"HX-Request": "true"},
    )
    assert r_upd.status_code == 200
    assert "Sara" in r_upd.text
    assert "Check switch port on VLAN 10 first" in r_upd.text
    assert "Manager Dispatch Instruction" in r_upd.text

    # 6. Bulk Assign both tickets to Ahmed
    r_bulk = client.post(
        "/tickets/bulk-assign",
        data={
            "ticket_ids": f"{t1_id},{t2_id}",
            "assigned_to_id": str(ahmed_id),
            "auto_status": "on",
            "manager_instructions": "Prioritize before noon",
        },
        follow_redirects=True,
    )
    assert r_bulk.status_code == 200
    assert "Assigned 2 ticket(s) to Ahmed" in r_bulk.text

    # 7. Filter by Assigned Technician + Department
    f_resp = client.get(f"/tickets?assigned_to={ahmed_id}&department=Finance")
    assert f_resp.status_code == 200
    assert "VLAN 10 switch port flapping" in f_resp.text
    assert "Printer offline on Reception" not in f_resp.text

    # 8. Export Tickets to Excel includes Assigned Technician, Assigned At, and Manager Instructions
    xlsx_resp = client.get(f"/tickets/export?assigned_to={ahmed_id}")
    assert xlsx_resp.status_code == 200
    wb = load_workbook(io.BytesIO(xlsx_resp.content))
    ws = wb.active
    headers = [cell.value for cell in ws[1]]
    assert "Assigned Technician" in headers
    assert "Assigned At" in headers
    assert "Manager Instructions" in headers
    tech_col = headers.index("Assigned Technician") + 1
    note_col = headers.index("Manager Instructions") + 1
    tech_vals = [ws.cell(row=r, column=tech_col).value for r in range(2, ws.max_row + 1)]
    note_vals = [ws.cell(row=r, column=note_col).value for r in range(2, ws.max_row + 1)]
    assert "Ahmed" in tech_vals
    assert "Prioritize before noon" in note_vals


def test_zammad_glpi_upgrades_sla_collision_templates_history_drift_and_autoscan(client):
    from datetime import datetime, timezone
    from app.database import SessionLocal
    from app.inventory_collector import CollectedSpecs
    from app.main import _apply_specs_to_device
    from app.models import Device, DeviceEvent, Ticket, parse_uptime_seconds, set_sla_targets

    # 1. Uptime parser unit checks (Windows, Cisco IOS, Linux, short reboot)
    assert parse_uptime_seconds("5d 3h 10m") == 5 * 86400 + 3 * 3600 + 600
    assert parse_uptime_seconds("2 weeks, 3 days, 4 hours, 15 minutes") == 17 * 86400 + 4 * 3600 + 900
    assert parse_uptime_seconds("up 42 days, 3:14") == 42 * 86400 + 3 * 3600 + 14 * 60
    assert parse_uptime_seconds("12 minutes") == 720

    # 2. Configurable SLA timers (default 30m / 2h / 8h / 24h) + Settings 4-hour auto-scan option
    set_page = client.get("/settings")
    assert set_page.status_code == 200
    assert "Every 4 Hours" in set_page.text
    assert "Ticket SLA Target Timers" in set_page.text

    save_cfg = client.post(
        "/settings",
        data={
            "scan_concurrency": "64",
            "default_winrm_port": "5985",
            "default_ssh_port": "22",
            "snmp_communities": "public",
            "auto_scan_interval_minutes": "240",
            "sla_urgent_minutes": "30",
            "sla_high_minutes": "120",
            "sla_medium_minutes": "480",
            "sla_low_minutes": "1440",
        },
        follow_redirects=True,
    )
    assert save_cfg.status_code == 200
    assert 'value="240" selected' in save_cfg.text

    db = SessionLocal()
    try:
        dev = db.query(Device).first()
        assert dev is not None
        dev_id = dev.id
        dev_ip = dev.ip_address

        # Create 3 tickets for this device (2 linked by device_id, 1 matched by IP only) -> triggers Repeat Issue >= 3 / 30d
        t_urgent = Ticket(
            ticket_code="TCK-9101",
            device_id=dev_id,
            device_name=dev.hostname,
            ip_address=dev_ip,
            title="Critical network drop on workstation",
            category="Network / Internet",
            priority="Urgent",
            status="Open",
        )
        t_high = Ticket(
            ticket_code="TCK-9102",
            device_id=dev_id,
            device_name=dev.hostname,
            ip_address=dev_ip,
            title="Printer spooler crash on workstation",
            category="Printer / Peripheral",
            priority="High",
            status="In Progress",
        )
        t_ip_only = Ticket(
            ticket_code="TCK-9103",
            device_id=None,
            device_name=dev.hostname,
            ip_address=dev_ip,
            title="ERP login slowness reported from IP",
            category="Software / Login Access",
            priority="Medium",
            status="Resolved",
        )
        db.add_all([t_urgent, t_high, t_ip_only])
        db.commit()
        db.refresh(t_urgent)
        db.refresh(t_high)
        assert t_urgent.sla_target_minutes == 30
        assert t_high.sla_target_minutes == 120
        assert t_ip_only.sla_target_minutes == 480
        t_urgent_id = t_urgent.id
    finally:
        db.close()

    # 3. Ticket Drawer renders live data-sla-due & Quick Resolution Templates
    drawer = client.get(f"/tickets/{t_urgent_id}/drawer")
    assert drawer.status_code == 200
    assert "data-sla-due=" in drawer.text
    assert "Quick Resolution Template" in drawer.text
    assert "Print Spooler Reset" in drawer.text
    assert "DHCP / VLAN Network Restored" in drawer.text

    # 4. Ticket Collision Detection (Heartbeat -> Other Viewer Sees Pill -> Leave Clears Pill)
    hb_a = client.post(
        f"/tickets/{t_urgent_id}/heartbeat",
        data={"viewer_id": "tab-hassen", "viewer_name": "Hassen"},
    )
    assert hb_a.status_code == 200
    assert "Currently being viewed by" not in hb_a.text

    hb_b = client.post(
        f"/tickets/{t_urgent_id}/heartbeat",
        data={"viewer_id": "tab-sara", "viewer_name": "Sara"},
    )
    assert hb_b.status_code == 200
    assert "Currently being viewed by Hassen" in hb_b.text

    # Queue table also reflects active viewer badge
    q_resp = client.get("/tickets")
    assert q_resp.status_code == 200
    assert "data-sla-due=" in q_resp.text
    assert "Hassen" in q_resp.text

    # Hassen leaves -> Sara no longer sees collision warning
    lv = client.post(f"/tickets/{t_urgent_id}/leave", data={"viewer_id": "tab-hassen"})
    assert lv.status_code == 204
    hb_b2 = client.post(
        f"/tickets/{t_urgent_id}/heartbeat",
        data={"viewer_id": "tab-sara", "viewer_name": "Sara"},
    )
    assert "Currently being viewed by Hassen" not in hb_b2.text
    client.post(f"/tickets/{t_urgent_id}/leave", data={"viewer_id": "tab-sara"})

    # 5. Spec-Drift & Unexpected Switch Reboot Detection during scan
    db = SessionLocal()
    try:
        sw = db.query(Device).filter(Device.id == dev_id).first()
        sw.device_type = "Switch"
        sw.ram_gb = 16.0
        sw.storage_total_gb = 250.0
        sw.storage_free_gb = 100.0
        sw.uptime = "3 weeks, 2 days, 4 hours, 10 minutes"
        db.commit()

        # Simulate new scan: uptime dropped to 12 minutes, RAM dropped to 8 GB, free disk dropped to 15 GB (6%)
        specs = CollectedSpecs(
            ip_address=dev_ip,
            alive=True,
            method="SSH",
            ram_gb=8.0,
            storage_total_gb=250.0,
            storage_free_gb=15.0,
            uptime="12 minutes",
        )
        _apply_specs_to_device(sw, specs, datetime.now(timezone.utc), db=db)
        db.commit()

        evs = db.query(DeviceEvent).filter(DeviceEvent.device_id == dev_id).all()
        ev_types = {e.event_type for e in evs}
        assert "reboot" in ev_types
        assert "hardware" in ev_types
        assert "low_disk" in ev_types
    finally:
        db.close()

    # 6. Device Inspector Drawer displays GLPI Ticket History + Repeat Issue (>=3/30d) + Spec-Drift Alerts
    dev_drawer = client.get(f"/devices/{dev_id}/drawer")
    assert dev_drawer.status_code == 200
    assert "Ticket History (" in dev_drawer.text
    assert "TCK-9101" in dev_drawer.text
    assert "TCK-9102" in dev_drawer.text
    assert "TCK-9103" in dev_drawer.text
    assert "Repeat Issue (" in dev_drawer.text
    assert "Recurring Fault Warning" in dev_drawer.text
    assert "Spec-Drift &amp; Health Alerts" in dev_drawer.text
    assert "Critical disk space (&lt;10%)" in dev_drawer.text or "free disk space dropped below 10%" in dev_drawer.text.lower()
    assert "Unexpected Switch reboot" in dev_drawer.text

    # Devices list page also shows Repeat Issue + Drift badges
    dev_list = client.get("/devices")
    assert dev_list.status_code == 200
    assert "Tickets/30d" in dev_list.text
    assert "Disk &lt;10%" in dev_list.text or "Switch Reboot" in dev_list.text

    # Reset SLA targets to defaults cleanly
    set_sla_targets(30, 120, 480, 1440)


def test_dispatch_synonyms_reassignment_htmx_bulk_and_inactive_guard(client):
    import json
    from app.database import SessionLocal
    from app.models import TeamMember, Ticket

    # 1. Verify filter tab labels and high_urgent alias
    page = client.get("/tickets")
    assert page.status_code == 200
    for label in ("All Tickets", "Unassigned", "In Progress", "High/Urgent", "Resolved", "Assign To", "Assign Selected to"):
        assert label in page.text

    hu_page = client.get("/tickets?tab=high_urgent")
    assert hu_page.status_code == 200

    # 2. Verify role/email form aliases & SQLAlchemy synonyms on TeamMember
    r_add = client.post(
        "/team",
        data={
            "full_name": "Nadia Mansour",
            "role": "Cloud Engineer",
            "email": "nadia@alsaiq.local",
        },
        follow_redirects=True,
    )
    assert r_add.status_code == 200 and "Nadia Mansour" in r_add.text

    db = SessionLocal()
    try:
        nadia = db.query(TeamMember).filter(TeamMember.role == "Cloud Engineer").first()
        hassen = db.query(TeamMember).filter(TeamMember.full_name == "Hassen").first()
        assert nadia is not None and nadia.email == "nadia@alsaiq.local"
        nadia_id, hassen_id = nadia.id, hassen.id

        t_sla_low = Ticket(
            ticket_code="TCK-9201",
            title="Dispatch verification ticket",
            requester="Tariq",
            department="Operations",
            category="Other",
            priority="Low",
            status="Open",
        )
        db.add(t_sla_low)
        db.commit()
        db.refresh(t_sla_low)
        assert t_sla_low.sla_target_label == "24h"
        t_id = t_sla_low.id
    finally:
        db.close()

    # 3. Assign to Hassen then reassign to Nadia via HTMX -> logs reassignment in history
    r1 = client.post(
        f"/tickets/{t_id}/assign",
        data={"assigned_to_id": str(hassen_id), "auto_status": "1"},
        headers={"HX-Request": "true"},
    )
    assert r1.status_code == 200
    r2 = client.post(
        f"/tickets/{t_id}/assign",
        data={"assigned_to_id": str(nadia_id), "auto_status": "1"},
        headers={"HX-Request": "true"},
    )
    assert r2.status_code == 200

    db = SessionLocal()
    try:
        ref = db.query(Ticket).filter(Ticket.id == t_id).first()
        assert ref.assigned_to_id == nadia_id
        assert any("reassigned from Hassen" in e["action"] for e in ref.activity_entries)
    finally:
        db.close()

    # 4. Deactivate Nadia -> queue & drawer still show Nadia Mansour (Inactive) instead of Unassigned
    client.post(f"/team/{nadia_id}/toggle", follow_redirects=True)
    q_after = client.get("/tickets/queue")
    assert "Nadia Mansour (Inactive)" in q_after.text
    d_after = client.get(f"/tickets/{t_id}/drawer")
    assert "Nadia Mansour (Inactive)" in d_after.text
    assert "Export Tickets to Excel" in d_after.text
    assert "Low (24h)" in d_after.text

    # 5. HTMX bulk assign returns HX-Trigger without page reload
    r_bulk_hx = client.post(
        "/tickets/bulk-assign",
        data={"ticket_ids": str(t_id), "assigned_to_id": str(hassen_id), "auto_status": "on"},
        headers={"HX-Request": "true"},
    )
    assert r_bulk_hx.status_code == 200
    trig = json.loads(r_bulk_hx.headers["hx-trigger"])
    assert trig["refreshWorkload"] is True and trig["refreshQueue"] is True
    assert "Assigned 1 ticket(s) to Hassen" in trig["toast"]["message"]

    # Clean up test records
    client.post(f"/tickets/{t_id}/delete", follow_redirects=False)
    client.post(f"/team/{nadia_id}/delete", follow_redirects=False)


def test_vlan12_windows_classification_oui_and_stale_other_backfill(client):
    from app.database import SessionLocal
    from app.inventory_collector import infer_device_type_from_signals, parse_open_ports_csv
    from app.main import _reclassify_stale_other_devices
    from app.models import Device
    from app.scanner import lookup_oui_vendor

    # 1. Verified fleet Dell & Gigabyte OUI lookups
    assert lookup_oui_vendor("8C:EC:4B:63:94:E8") == "Dell"
    assert lookup_oui_vendor("E4:54:E8:11:22:33") == "Dell"
    assert lookup_oui_vendor("10:98:19:AA:BB:CC") == "Dell"
    assert lookup_oui_vendor("40:8D:5C:AA:BB:CC") == "Giga-Byte"

    # 2. Signal-based classification for firewalled routed-VLAN hosts
    assert parse_open_ports_csv("135, 445, 3389") == [135, 445, 3389]
    assert infer_device_type_from_signals([135, 445, 3389], hostname="NB-ICU.DHEBH.LOCAL") == "PC"
    assert infer_device_type_from_signals([], hostname="LAB-MICRO.DHEBH.LOCAL", scan_method="NetBIOS Probe") == "PC"
    assert infer_device_type_from_signals([135, 445], hostname="DC01.DHEBH.LOCAL") == "Server"
    assert infer_device_type_from_signals([22, 23, 80, 443], hostname="HOST-192-168-12-1") == "Switch"
    assert infer_device_type_from_signals([80, 9100], hostname="SP 400DN") == "Printer"

    # 3. Startup backfill upgrades stale 'Other' Windows PCs/Switches & fills missing Dell vendor
    db = SessionLocal()
    try:
        pc_other = Device(
            hostname="Lab-store.DHEBH.LOCAL",
            device_type="Other",
            ip_address="192.168.12.109",
            mac_address="8C:EC:4B:63:94:E8",
            open_ports="135, 445, 3389",
            last_scan_method="NetBIOS Probe",
            status="Online",
        )
        sw_other = Device(
            hostname="HOST-192-168-12-1",
            device_type="Other",
            ip_address="192.168.12.1",
            open_ports="22, 23, 80, 443",
            status="Online",
        )
        db.add_all([pc_other, sw_other])
        db.commit()
        pc_id, sw_id = pc_other.id, sw_other.id

        changed = _reclassify_stale_other_devices(db)
        assert changed >= 2

        db.refresh(pc_other)
        db.refresh(sw_other)
        assert pc_other.device_type == "PC"
        assert pc_other.vendor == "Dell"
        assert sw_other.device_type == "Switch"

        db.delete(pc_other)
        db.delete(sw_other)
        db.commit()
    finally:
        db.close()


def test_ip_remote_relay_viewer_agent_control_and_drawer_links(client):
    from app.database import SessionLocal
    from app.models import Device, Ticket

    target_ip = "192.168.10.15"

    # 1. GET /remote/{ip_address} renders glassmorphic dark viewer with all toolbar controls
    page = client.get(f"/remote/{target_ip}")
    assert page.status_code == 200
    for marker in (
        "#0B1120",
        'id="remote-canvas"',
        "View Only",
        "Win Key",
        "Task Mgr",
        'id="quality-slider"',
        'id="fps-badge"',
        "Disconnect",
        f"/ws/viewer/{target_ip}",
    ):
        assert marker in page.text

    # 2. Device Inspector Drawer & Ticket Detail Drawer both expose Live Control link (/remote/<ip>)
    db = SessionLocal()
    try:
        dev = db.query(Device).filter(Device.ip_address == target_ip).first()
        assert dev is not None
        dev.device_type = "PC"
        db.commit()
        dev_id = dev.id
        tkt = db.query(Ticket).filter(Ticket.device_id == dev_id).first()
        assert tkt is not None
        tkt_id = tkt.id
    finally:
        db.close()

    dev_drawer = client.get(f"/devices/{dev_id}/drawer")
    assert dev_drawer.status_code == 200
    assert f'href="/remote/{target_ip}"' in dev_drawer.text
    assert "Live Control" in dev_drawer.text

    tkt_drawer = client.get(f"/tickets/{tkt_id}/drawer")
    assert tkt_drawer.status_code == 200
    assert f'href="/remote/{target_ip}"' in tkt_drawer.text
    assert "Live Control" in tkt_drawer.text

    # 3. Full IP-keyed WebSocket relay: agent connect -> inventory -> viewer start_stream -> JPEG -> control -> stop_stream
    with client.websocket_connect(f"/ws/agent/{target_ip}") as agent_ws:
        agent_ws.send_json(
            {
                "type": "inventory",
                "data": {
                    "hostname": "FIN-WS-01",
                    "ip_address": target_ip,
                    "os_firmware": "Microsoft Windows 11 Pro",
                    "cpu_model": "Intel Core i7-13700",
                    "cpu_cores": 16,
                    "ram_gb": 32.0,
                    "logged_in_user": "s.morgan",
                },
            }
        )

        # Online agents endpoint reflects the connected client agent
        api_resp = client.get("/api/remote/agents")
        assert api_resp.status_code == 200
        payload = api_resp.json()
        matched = [a for a in payload["agents"] if a["ip_address"] == target_ip]
        assert len(matched) == 1
        assert matched[0]["hostname"] == "FIN-WS-01"
        assert matched[0]["streaming"] is False

        with client.websocket_connect(f"/ws/viewer/{target_ip}") as viewer_ws:
            v_online = viewer_ws.receive_json()
            assert v_online["type"] == "agent_online"
            assert v_online["ip_address"] == target_ip
            assert v_online["control_enabled"] is False

            # First viewer automatically triggers start_stream on agent
            a_start = agent_ws.receive_json()
            assert a_start["type"] == "start_stream"

            # Binary JPEG frame broadcast
            jpeg_bytes = b"\xff\xd8\xff\xe0REMOTE_RELAY_JPEG\xff\xd9"
            agent_ws.send_bytes(jpeg_bytes)
            assert viewer_ws.receive_bytes() == jpeg_bytes

            # View-Only default drops mouse_click; set_quality still relays
            viewer_ws.send_json({"type": "mouse_click", "x": 0.5, "y": 0.5, "button": "left"})
            viewer_ws.send_json({"type": "set_quality", "quality": 80})
            a_qual = agent_ws.receive_json()
            assert a_qual["type"] == "set_quality" and a_qual["quality"] == 80

            # Enable Full Control -> mouse & keyboard events relay cleanly
            viewer_ws.send_json({"type": "set_control", "enabled": True})
            a_ctrl = agent_ws.receive_json()
            assert a_ctrl == {"type": "set_control", "enabled": True}
            v_ctrl = viewer_ws.receive_json()
            assert v_ctrl["type"] == "control_state" and v_ctrl["enabled"] is True

            for ev in (
                {"type": "mouse_move", "x": 0.25, "y": 0.75},
                {"type": "mouse_click", "x": 0.25, "y": 0.75, "button": "left"},
                {"type": "mouse_double_click", "x": 0.25, "y": 0.75, "button": "left"},
                {"type": "mouse_scroll", "x": 0.25, "y": 0.75, "delta_y": -120},
                {"type": "key_press", "key": "win"},
                {"type": "type_text", "text": "hello"},
                {"type": "hotkey", "keys": ["ctrl", "shift", "esc"]},
            ):
                viewer_ws.send_json(ev)
                relayed = agent_ws.receive_json()
                assert relayed == ev

        # Last viewer closed -> agent receives control reset + stop_stream
        a_reset = agent_ws.receive_json()
        assert a_reset == {"type": "set_control", "enabled": False}
        a_stop = agent_ws.receive_json()
        assert a_stop["type"] == "stop_stream"


def test_agent_download_endpoints_and_remote_push_route(client, monkeypatch):
    from app.database import SessionLocal
    from app.models import Device, DeviceEvent
    from app.remote_agent import build_interactive_task_xml
    import app.main as app_main

    # 1. Agent download endpoints serve client_agent.py and requirements.txt
    py_resp = client.get("/agent/client_agent.py")
    assert py_resp.status_code == 200
    assert "pyautogui.FAILSAFE = True" in py_resp.text
    assert "/ws/agent/" in py_resp.text

    req_resp = client.get("/agent/requirements.txt")
    assert req_resp.status_code == 200
    for pkg in ("websockets", "mss", "Pillow", "pyautogui", "psutil"):
        assert pkg in req_resp.text

    # 2. Task Scheduler XML targets NT AUTHORITY\INTERACTIVE (S-1-5-4) with auto-restart watchdog
    xml = build_interactive_task_xml()
    assert "<GroupId>S-1-5-4</GroupId>" in xml
    assert "NetTrack_Remote_Agent.ps1" in xml
    assert "<Interval>PT1M</Interval>" in xml
    assert "<RestartOnFailure>" in xml

    # 3. POST /devices/{id}/push-remote-agent resolves Vault creds, passes domain_hint, pushes, and logs DeviceEvent
    captured = {}

    def _fake_push(ip, creds, ps1_content, hostname_hint=None, domain_hint=None):
        captured["ip"] = ip
        captured["creds"] = creds
        captured["has_engine"] = "NetTrackRemoteEngine" in ps1_content
        captured["has_free_console"] = "FreeConsole()" in ps1_content
        captured["hostname"] = hostname_hint
        captured["domain_hint"] = domain_hint
        return True, f"Pushed & launched Live Remote Agent on {ip} in active session."

    monkeypatch.setattr(app_main, "push_remote_agent_sync", _fake_push)

    db = SessionLocal()
    try:
        dev = db.query(Device).filter(Device.ip_address == "192.168.10.15").first()
        assert dev is not None
        dev_id = dev.id
    finally:
        db.close()

    resp = client.post(
        f"/devices/{dev_id}/push-remote-agent",
        headers={"Accept": "application/json"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["ok"] is True
    assert captured["ip"] == "192.168.10.15"
    assert captured["has_engine"] is True
    assert captured["has_free_console"] is True
    assert captured["domain_hint"] == "CORP.LOCAL"
    assert len(captured["creds"]) >= 1

    # 4. Multi-reconnect & Live Control bridge test: native agent serves Viewer 1, closes, then serves Viewer 2 via /ws/viewer/<ip>
    import struct
    from app.main import _get_or_create_remote_token

    db = SessionLocal()
    try:
        tok = _get_or_create_remote_token(db)
    finally:
        db.close()

    bridge_ip = "192.168.10.222"
    with client.websocket_connect(
        f"/ws/remote/agent?hostname=BRIDGE-PC&ip={bridge_ip}&user=CORP%5Cuser1&token={tok}"
    ) as native_agent:
        # Session 1 via /ws/viewer/{ip} (bridged to native remote_hub agent!)
        with client.websocket_connect(f"/ws/viewer/{bridge_ip}") as v1:
            assert v1.receive_json()["type"] == "agent_online"
            assert native_agent.receive_json()["type"] == "start"
            frame1 = struct.pack("<HHHH", 1280, 720, 0, 1) + b"\xff\xd8\xff\xe0S1\xff\xd9"
            native_agent.send_bytes(frame1)
            assert v1.receive_bytes() == frame1
        assert native_agent.receive_json()["type"] == "stop"

        # Session 2 reconnect via /ws/viewer/{ip} -> receives start again + streams cleanly + Full Control translates mouse_click
        with client.websocket_connect(f"/ws/viewer/{bridge_ip}") as v2:
            assert v2.receive_json()["type"] == "agent_online"
            assert native_agent.receive_json()["type"] == "start"
            frame2 = struct.pack("<HHHH", 1280, 720, 0, 1) + b"\xff\xd8\xff\xe0S2\xff\xd9"
            native_agent.send_bytes(frame2)
            assert v2.receive_bytes() == frame2

            v2.send_json({"type": "set_control", "enabled": True})
            assert v2.receive_json() == {"type": "control_state", "enabled": True}
            v2.send_json({"type": "mouse_click", "x": 0.4, "y": 0.6, "button": "left"})
            assert native_agent.receive_json()["type"] == "mouse_down"
            assert native_agent.receive_json()["type"] == "mouse_up"
        assert native_agent.receive_json()["type"] == "stop"

    db = SessionLocal()
    try:
        ev = (
            db.query(DeviceEvent)
            .filter(DeviceEvent.device_id == dev_id, DeviceEvent.event_type == "remote_session")
            .order_by(DeviceEvent.id.desc())
            .first()
        )
        assert ev is not None and "Pushed Live Remote Agent" in ev.summary
    finally:
        db.close()


def test_mysql_support_helpers_backup_size_and_sqlite_migration(client, tmp_path, monkeypatch):
    import json
    import zipfile
    from pathlib import Path
    from sqlalchemy import create_engine, text
    import app.backup_manager as bm
    import app.database as db_mod
    from scripts.migrate_sqlite_to_mysql import MIGRATION_TABLE_ORDER, migrate_sqlite_to_target

    # 1. MySQL URL detection, utf8mb4 enforcement, and password masking
    raw_mysql = "mysql+pymysql://nettrack:Sup3rSecret!@db.local:3306/nettrack"
    assert db_mod.is_mysql_url(raw_mysql) is True
    assert db_mod.is_sqlite_url(raw_mysql) is False
    assert "charset=utf8mb4" in db_mod._ensure_mysql_utf8mb4(raw_mysql)
    masked = db_mod.mask_database_url(raw_mysql)
    assert "Sup3rSecret!" not in masked
    assert "nettrack:***@" in masked

    # 2. Dialect-agnostic ensure_schema works cleanly on a legacy partial SQLite schema via inspect()
    legacy_db = tmp_path / "legacy_partial.db"
    legacy_eng = db_mod.build_engine(f"sqlite:///{legacy_db.as_posix()}")
    try:
        with legacy_eng.begin() as conn:
            conn.execute(text("CREATE TABLE team_members (id INTEGER PRIMARY KEY, full_name VARCHAR(120) NOT NULL, created_at DATETIME NOT NULL)"))
        db_mod.ensure_schema(legacy_eng)
        from sqlalchemy import inspect as sa_inspect
        cols = {c["name"] for c in sa_inspect(legacy_eng).get_columns("team_members")}
        assert {"role_specialty", "email_or_ext", "telegram_chat_id", "is_active"}.issubset(cols)
    finally:
        legacy_eng.dispose()

    # 3. MySQL information_schema DB size helper
    class _FakeConn:
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def execute(self, stmt):
            assert "information_schema.tables" in str(stmt)
            class _R:
                def scalar(self): return 204800  # 200.0 KB
            return _R()

    class _FakeEng:
        def connect(self): return _FakeConn()

    assert db_mod.get_database_size_kb(_FakeEng(), db_url=raw_mysql) == 200.0

    # 4. MySQL mysqldump backup path packages .sql + backup_manifest.json cleanly
    def _fake_mysqldump(url, out_sql: Path):
        out_sql.write_text("-- Mock MySQL Dump\nCREATE TABLE vlans (id INT);\n", encoding="utf-8")

    monkeypatch.setattr(bm, "_run_mysqldump", _fake_mysqldump)
    bak_info = bm.create_backup(retention_count=5, db_url=raw_mysql)
    bak_zip = Path(bak_info["path"])
    assert bak_zip.exists()
    with zipfile.ZipFile(bak_zip, "r") as zf:
        names = zf.namelist()
        assert "nettrack_mysql.sql" in names
        assert "backup_manifest.json" in names
        manifest = json.loads(zf.read("backup_manifest.json").decode("utf-8"))
        assert manifest["engine"] == "mysql"
        assert manifest["database_name"] == "nettrack"
    bm.delete_backup(bak_info["filename"])

    # 5. End-to-end 15-table migration script (copies all 15 tables in FK order without touching .fernet.key)
    assert set(MIGRATION_TABLE_ORDER) == {
        "vlans", "ip_addresses", "devices", "ip_phones", "tickets", "team_members",
        "device_events", "kb_articles", "staff_users", "app_settings",
        "ticket_external_events", "ticket_diagnostic_snapshots",
        "ticket_remediation_runs", "ticket_feedback", "security_audit_logs",
    }
    src_sqlite = Path(db_mod.DATABASE_URL.replace("sqlite:///", "", 1))
    dst_db = tmp_path / "migrated_target.db"
    dst_url = f"sqlite:///{dst_db.as_posix()}"
    counts = migrate_sqlite_to_target(src_sqlite, dst_url, truncate=False)
    assert counts["vlans"] >= 2
    assert counts["devices"] >= 6
    assert counts["tickets"] >= 4
    assert counts["team_members"] >= 4
    assert counts["kb_articles"] >= 1

    # Re-running with truncate=True succeeds cleanly
    counts2 = migrate_sqlite_to_target(src_sqlite, dst_url, truncate=True)
    assert counts2 == counts







