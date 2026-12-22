import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest
from fastapi.testclient import TestClient


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    tmp_dir = tmp_path_factory.mktemp("nettrack_integrations_test")
    db_path = tmp_dir / "test_integrations.db"
    os.environ["DATABASE_URL"] = f"sqlite:///{db_path.as_posix()}"
    os.environ["AUTO_SEED"] = "true"
    os.environ["DISABLE_TELEGRAM_POLLING"] = "true"
    os.environ["ZABBIX_WEBHOOK_SECRET"] = "test-zabbix-secret-123"

    from app.main import app

    with TestClient(app) as c:
        yield c


def test_zabbix_webhook_auth_idempotency_and_autoresolve(client: TestClient):
    payload = {
        "event_id": "zbx-evt-9001",
        "trigger_id": "trig-442",
        "event_status": "PROBLEM",
        "severity": "Disaster",
        "host_name": "FIN-WS-01",
        "host_ip": "192.168.10.15",
        "alert_title": "High CPU utilization on FIN-WS-01",
        "alert_message": "CPU > 95% for 5 minutes",
        "event_time": "2026-12-22T08:00:00Z",
        "raw_data": {"item": "system.cpu.util"},
    }

    # Missing or wrong token returns 401
    unauth = client.post("/api/webhooks/zabbix", json=payload)
    assert unauth.status_code == 401
    bad_auth = client.post(
        "/api/webhooks/zabbix",
        json=payload,
        headers={"X-Zabbix-Token": "wrong-token"},
    )
    assert bad_auth.status_code == 401

    # Valid PROBLEM webhook creates ticket + external event + offline snapshot (no live WS agent)
    ok = client.post(
        "/api/webhooks/zabbix",
        json=payload,
        headers={"X-Zabbix-Token": "test-zabbix-secret-123"},
    )
    assert ok.status_code == 200
    body = ok.json()
    assert body["action"] == "created"
    ticket_id = body["ticket_id"]
    assert body["device_id"] is not None

    # Snapshots endpoint should reflect the offline snapshot queued on PROBLEM
    snaps_resp = client.get(f"/api/tickets/{ticket_id}/snapshots")
    assert snaps_resp.status_code == 200
    snaps = snaps_resp.json()
    assert len(snaps) == 1
    assert snaps[0]["status"] == "offline"

    # Repeat webhook with same event_id updates idempotently instead of creating a duplicate ticket
    upd_payload = dict(payload, event_status="UPDATE", alert_message="CPU still 96%")
    upd = client.post(
        "/api/webhooks/zabbix",
        json=upd_payload,
        headers={"X-Zabbix-Token": "test-zabbix-secret-123"},
    )
    assert upd.status_code == 200
    assert upd.json()["action"] == "updated"
    assert upd.json()["ticket_id"] == ticket_id

    # RESOLVED webhook auto-resolves the linked ticket
    res_payload = dict(payload, event_status="RESOLVED", alert_message="CPU back to normal")
    res = client.post(
        "/api/webhooks/zabbix",
        json=res_payload,
        headers={"X-Zabbix-Token": "test-zabbix-secret-123"},
    )
    assert res.status_code == 200
    assert res.json()["action"] == "resolved"
    assert res.json()["ticket_id"] == ticket_id

    drawer = client.get(f"/tickets/{ticket_id}/drawer")
    assert drawer.status_code == 200
    assert "Resolved" in drawer.text
    assert "Diagnostic Snapshot" in drawer.text


def test_snapshot_post_and_newest_first_ordering(client: TestClient):
    res = client.post(
        "/api/webhooks/zabbix",
        json={
            "event_id": "zbx-evt-9002",
            "event_status": "PROBLEM",
            "severity": "Average",
            "host_name": "UNKNOWN-HOST",
            "host_ip": "10.99.99.99",
            "alert_title": "Disk space warning",
        },
        headers={"X-Zabbix-Token": "test-zabbix-secret-123"},
    )
    assert res.status_code == 200
    ticket_id = res.json()["ticket_id"]

    s1 = client.post(
        f"/api/tickets/{ticket_id}/snapshots",
        json={
            "status": "completed",
            "cpu_percent": 32.5,
            "ram_used_pct": 61.0,
            "disk_free_gb": 42.1,
            "uptime_seconds": 3600,
            "ip_address": "10.99.99.99",
            "vlan_id": 20,
            "top_processes": [{"pid": 100, "name": "python.exe", "cpu_percent": 12.0, "memory_percent": 4.2}],
            "recent_errors": [{"source": "Disk", "event_id": 7, "message": "Bad block"}],
        },
    )
    assert s1.status_code == 200
    assert s1.json()["cpu_percent"] == 32.5

    s2 = client.post(
        f"/api/tickets/{ticket_id}/snapshots",
        json={
            "status": "completed",
            "cpu_percent": 77.2,
            "ram_used_pct": 80.5,
            "disk_free_gb": 41.9,
            "uptime_seconds": 3660,
            "ip_address": "10.99.99.99",
            "vlan_id": 20,
        },
    )
    assert s2.status_code == 200

    listing = client.get(f"/api/tickets/{ticket_id}/snapshots")
    assert listing.status_code == 200
    items = listing.json()
    assert len(items) == 2
    assert items[0]["cpu_percent"] == 77.2
    assert items[1]["cpu_percent"] == 32.5
    assert items[1]["top_processes"][0]["name"] == "python.exe"
