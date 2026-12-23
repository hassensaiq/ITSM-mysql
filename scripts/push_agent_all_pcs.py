"""Bulk SMB push of NetTrack_Remote_Agent.ps1 to online Windows PCs in NetTrack inventory.

Usage:
    python scripts/push_agent_all_pcs.py --dry-run
    python scripts/push_agent_all_pcs.py --workers 4
    python scripts/push_agent_all_pcs.py --vlan-id 12 --limit 50
"""

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from sqlalchemy.orm import joinedload  # noqa: E402

from app.core.security import log_audit_event  # noqa: E402
from app.database import SessionLocal  # noqa: E402
from app.main import (  # noqa: E402
    _get_global_creds,
    _get_or_create_remote_token,
    _get_server_lan_ip,
    resolve_credential_candidates,
)
from app.models import Device  # noqa: E402
from app.remote_agent import build_remote_agent_ps1, push_remote_agent_sync  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Push NetTrack Live Remote Agent to online Windows PCs.")
    parser.add_argument("--dry-run", action="store_true", help="List target PCs without pushing.")
    parser.add_argument("--vlan-id", type=int, default=None, help="Filter by internal VLAN DB id.")
    parser.add_argument("--limit", type=int, default=300, help="Maximum PCs to target (default 300).")
    parser.add_argument("--workers", type=int, default=4, help="Parallel SMB push workers (default 4).")
    parser.add_argument("--port", type=int, default=8008, help="NetTrack server port (default 8008).")
    args = parser.parse_args()

    db = SessionLocal()
    try:
        server_ip = _get_server_lan_ip()
        token = _get_or_create_remote_token(db)
        ps1_content = build_remote_agent_ps1(server_ip, args.port, token)
        global_creds = _get_global_creds(db)

        q = (
            db.query(Device)
            .options(joinedload(Device.vlan))
            .filter(
                Device.device_type == "PC",
                Device.status == "Online",
                Device.ip_address.isnot(None),
                Device.ip_address != "",
            )
            .order_by(Device.ip_address.asc())
        )
        if args.vlan_id is not None:
            q = q.filter(Device.vlan_id == args.vlan_id)

        targets = [d for d in q.limit(args.limit).all() if d.ip_address.strip() != server_ip]
        print(f"Server IP: {server_ip}:{args.port} | Target online PCs: {len(targets)}")

        if args.dry_run:
            for d in targets:
                vlan_tag = f"VLAN {d.vlan.vlan_id}" if d.vlan else "VLAN -"
                print(f"[DRY-RUN] {d.ip_address:<16} {d.hostname:<24} {vlan_tag}")
            return 0

        if not targets:
            print("No target PCs found.")
            return 0

        jobs = [
            (
                d.id,
                d.hostname,
                d.ip_address.strip(),
                d.domain_workgroup,
                resolve_credential_candidates(device=d, vlan=d.vlan, global_creds=global_creds),
            )
            for d in targets
        ]

        succeeded = 0
        failed = 0

        def _push(job):
            dev_id, hostname, ip_addr, dom, creds = job
            try:
                ok, detail = push_remote_agent_sync(
                    ip_addr, creds, ps1_content, hostname_hint=hostname, domain_hint=dom
                )
            except Exception as exc:
                ok, detail = False, f"{type(exc).__name__}: {exc}"
            return dev_id, hostname, ip_addr, ok, detail

        with ThreadPoolExecutor(max_workers=max(1, min(args.workers, 8))) as pool:
            futs = [pool.submit(_push, j) for j in jobs]
            for fut in as_completed(futs):
                _id, hostname, ip_addr, ok, detail = fut.result()
                tag = "OK" if ok else "FAIL"
                if ok:
                    succeeded += 1
                else:
                    failed += 1
                print(f"[{tag:<4}] {ip_addr:<16} {hostname:<24} {detail}")

        log_audit_event(
            db,
            "REMOTE_AGENT_BULK_PUSH",
            actor_username="cli_bulk_push",
            status="success" if failed == 0 else "error",
            details={
                "source": "cli_script",
                "targeted": len(jobs),
                "succeeded": succeeded,
                "failed": failed,
                "vlan_id": args.vlan_id,
            },
        )
        print(f"\nSummary: {succeeded} succeeded, {failed} failed, {len(jobs)} total.")
        return 0 if failed == 0 else 1
    finally:
        db.close()


if __name__ == "__main__":
    raise SystemExit(main())
