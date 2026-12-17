import json
from datetime import datetime, timedelta, timezone
from sqlalchemy.orm import Session

from app.database import SessionLocal, ensure_schema
from app.models import Device, IPAddress, TeamMember, Ticket, VLAN
from app.security import encrypt_secret


def seed_team_members(db: Session) -> bool:
    """Seed 4 default IT technicians if the team_members table is empty."""
    if db.query(TeamMember).count() > 0:
        return False
    members = [
        TeamMember(
            full_name="Hassen",
            role_specialty="Network Engineer",
            email_or_ext="hassen@alsaiq.local • Ext 101",
            is_active=True,
        ),
        TeamMember(
            full_name="Ahmed",
            role_specialty="Desktop Support",
            email_or_ext="ahmed@alsaiq.local • Ext 102",
            is_active=True,
        ),
        TeamMember(
            full_name="Sara",
            role_specialty="Systems Admin",
            email_or_ext="sara@alsaiq.local • Ext 103",
            is_active=True,
        ),
        TeamMember(
            full_name="Khalid",
            role_specialty="Helpdesk Specialist",
            email_or_ext="khalid@alsaiq.local • Ext 104",
            is_active=True,
        ),
    ]
    db.add_all(members)
    db.commit()
    return True


def seed_data(db: Session) -> bool:
    """Populate 2 sample VLANs, 6 sample devices (with specs), 4 IT technicians, and 4 received tickets if empty."""
    seed_team_members(db)
    if db.query(VLAN).count() > 0:
        return False

    now = datetime.now(timezone.utc)

    vlan10 = VLAN(
        vlan_id=10,
        name="Corporate-LAN",
        subnet_cidr="192.168.10.0/24",
        gateway="192.168.10.1",
        description="User workstations, office printers, and VoIP phones",
        default_admin_user="Administrator",
        default_admin_password_enc=encrypt_secret("DemoVlan10!Pass"),
    )
    vlan20 = VLAN(
        vlan_id=20,
        name="Mgmt-Infra",
        subnet_cidr="10.10.20.0/24",
        gateway="10.10.20.1",
        description="Core switches, edge switches, Linux servers, and management",
        default_admin_user="netadmin",
    )
    db.add_all([vlan10, vlan20])
    db.flush()

    reservations = [
        IPAddress(
            vlan_id=vlan10.id,
            ip_address="192.168.10.1",
            status="Reserved",
            note="Default Gateway (VLAN 10)",
            last_seen=now,
        ),
        IPAddress(
            vlan_id=vlan10.id,
            ip_address="192.168.10.2",
            status="Reserved",
            note="Reserved for Secondary DNS",
        ),
        IPAddress(
            vlan_id=vlan20.id,
            ip_address="10.10.20.1",
            status="Reserved",
            note="Default Gateway (VLAN 20)",
            last_seen=now,
        ),
    ]
    db.add_all(reservations)

    devices = [
        Device(
            hostname="FIN-WS-01",
            device_type="PC",
            ip_address="192.168.10.15",
            mac_address="14:FE:B5:3C:4D:01",
            vendor="Dell",
            vlan_id=vlan10.id,
            department_location="Finance / Floor 2",
            os_firmware="Microsoft Windows 11 Pro",
            os_build="26100",
            domain_workgroup="CORP.LOCAL",
            manufacturer="Dell Inc.",
            model="OptiPlex 7010",
            serial_number="DL7010X92A",
            cpu_model="Intel Core i7-13700",
            cpu_cores=16,
            ram_gb=32.0,
            storage_total_gb=476.0,
            storage_free_gb=284.5,
            disk_details="C: 284.5/476.0 GB free",
            logged_in_user="CORP\\s.morgan",
            uptime="6d 4h 18m",
            open_ports="3389, 445, 5985",
            status="Online",
            rdp_username="Administrator",
            admin_username="Administrator",
            admin_password_enc=encrypt_secret("DemoPc!Pass"),
            ssh_port=22,
            winrm_port=5985,
            last_checked=now,
            last_scanned=now,
            last_scan_method="WinRM",
        ),
        Device(
            hostname="HR-WS-04",
            device_type="PC",
            ip_address="192.168.10.22",
            mac_address="3C:D9:2B:3C:4D:02",
            vendor="HP / HPE",
            vlan_id=vlan10.id,
            department_location="HR / Floor 1",
            os_firmware="Microsoft Windows 11 Pro",
            os_build="22631",
            domain_workgroup="CORP.LOCAL",
            manufacturer="HP",
            model="EliteDesk 800 G9",
            serial_number="HP800G941B",
            cpu_model="Intel Core i5-12500",
            cpu_cores=6,
            ram_gb=16.0,
            storage_total_gb=476.0,
            storage_free_gb=190.2,
            disk_details="C: 190.2/476.0 GB free",
            logged_in_user="CORP\\a.chen",
            uptime="0d 0h 0m",
            open_ports="",
            status="Offline",
            rdp_username="itadmin",
            admin_username="itadmin",
            ssh_port=22,
            winrm_port=5985,
            last_checked=now,
            last_scanned=now,
            last_scan_method="WinRM",
        ),
        Device(
            hostname="PRN-LOBBY-01",
            device_type="Printer",
            ip_address="192.168.10.50",
            mac_address="EC:B1:D7:3C:4D:03",
            vendor="HP / HPE",
            vlan_id=vlan10.id,
            department_location="Main Lobby",
            os_firmware="HP LaserJet Pro M404dn",
            manufacturer="HP",
            model="LaserJet Pro M404dn",
            serial_number="VNC3K19402",
            open_ports="80, 443",
            status="Online",
            web_admin_url="http://192.168.10.50",
            last_checked=now,
            last_scanned=now,
            last_scan_method="Unauthenticated",
        ),
        Device(
            hostname="CORE-SW-01",
            device_type="Switch",
            ip_address="10.10.20.2",
            mac_address="00:1B:D5:11:22:01",
            vendor="Cisco",
            vlan_id=vlan20.id,
            department_location="Server Room Rack A",
            os_firmware="Cisco IOS XE 17.9.4a",
            manufacturer="Cisco",
            model="Catalyst 9300-48P",
            serial_number="FCW2318L09K",
            uptime="48d 11h 5m",
            open_ports="22, 443",
            status="Online",
            admin_username="netadmin",
            ssh_port=22,
            web_admin_url="https://10.10.20.2",
            last_checked=now,
            last_scanned=now,
            last_scan_method="SSH",
        ),
        Device(
            hostname="EDGE-SW-02",
            device_type="Switch",
            ip_address="10.10.20.3",
            mac_address="20:4C:03:11:22:02",
            vendor="Aruba / HPE",
            vlan_id=vlan20.id,
            department_location="IDF Closet Floor 2",
            os_firmware="ArubaOS-CX 10.10.1090",
            manufacturer="Aruba",
            model="CX 6200F 24G",
            serial_number="CN12KL804P",
            uptime="31d 7h 42m",
            open_ports="22, 443",
            status="Online",
            admin_username="netadmin",
            ssh_port=22,
            web_admin_url="https://10.10.20.3",
            last_checked=now,
            last_scanned=now,
            last_scan_method="SSH",
        ),
        Device(
            hostname="APP-SRV-01",
            device_type="Server",
            ip_address="10.10.20.10",
            mac_address="00:50:56:88:19:01",
            vendor="VMware",
            vlan_id=vlan20.id,
            department_location="Server Room Rack B",
            os_firmware="Ubuntu 24.04.1 LTS",
            os_build="6.8.0-49-generic",
            manufacturer="Dell Inc.",
            model="PowerEdge R650",
            serial_number="DLR650M88Q",
            cpu_model="Intel Xeon Silver 4314",
            cpu_cores=16,
            ram_gb=64.0,
            storage_total_gb=1800.0,
            storage_free_gb=1120.4,
            disk_details="/ 1120.4/1800.0 GB free",
            logged_in_user="ubuntu",
            uptime="up 24 days, 3 hours",
            open_ports="22, 80, 443",
            status="Online",
            admin_username="ubuntu",
            admin_password_enc=encrypt_secret("DemoSrv!Pass"),
            ssh_port=22,
            web_admin_url="https://10.10.20.10:9090",
            last_checked=now,
            last_scanned=now,
            last_scan_method="SSH",
        ),
    ]
    db.add_all(devices)
    db.flush()

    tickets = [
        Ticket(
            ticket_code="TCK-1001",
            device_id=devices[1].id,
            device_name=devices[1].hostname,
            ip_address=devices[1].ip_address,
            vlan_label=f"VLAN {vlan10.vlan_id} - {vlan10.name}",
            hardware_specs=devices[1].hardware_summary,
            title="Workstation offline after overnight Windows update",
            description="User reports Ethernet icon shows disconnected since 08:30 AM. Unable to access shared drives or internal ERP portal.",
            requester="Alex Chen",
            department="HR",
            source="Client Web Portal",
            category="Network / Internet",
            priority="Urgent",
            status="Open",
            technician_notes="Verify patch port Gi1/0/14 on EDGE-SW-02 and check Intel NIC driver rollback.",
            activity_log=json.dumps([
                {"ts": (now - timedelta(minutes=18)).strftime("%Y-%m-%d %H:%M UTC"), "actor": "System", "action": "Ticket received from Email Helpdesk and linked to HR-WS-04 (192.168.10.22)."}
            ]),
            created_at=now - timedelta(minutes=18),
            updated_at=now - timedelta(minutes=18),
        ),
        Ticket(
            ticket_code="TCK-1002",
            device_id=devices[3].id,
            device_name=devices[3].hostname,
            ip_address=devices[3].ip_address,
            vlan_label=f"VLAN {vlan20.vlan_id} - {vlan20.name}",
            hardware_specs=devices[3].hardware_summary,
            title="High optical RX attenuation warning on SFP+ uplink Te1/1/1",
            description="SNMP trap flagged -14.2 dBm receive power on core uplink to IDF Floor 2. Inspect fiber patch cord and replace SFP+ transceiver if degraded.",
            requester="NOC Monitor",
            department="IT",
            source="SNMP Alert",
            category="Hardware",
            priority="High",
            status="In Progress",
            technician_notes="Spare Cisco SFP-10G-SR staged in Server Room Rack A. Cleaning LC connectors during lunch window.",
            activity_log=json.dumps([
                {"ts": (now - timedelta(hours=1)).strftime("%Y-%m-%d %H:%M UTC"), "actor": "Local Admin", "action": "Status changed to In Progress — scheduled optics inspection."},
                {"ts": (now - timedelta(hours=3)).strftime("%Y-%m-%d %H:%M UTC"), "actor": "NOC Monitor", "action": "Auto-generated High priority ticket for CORE-SW-01."},
            ]),
            created_at=now - timedelta(hours=3),
            updated_at=now - timedelta(hours=1),
        ),
        Ticket(
            ticket_code="TCK-1003",
            device_id=devices[0].id,
            device_name=devices[0].hostname,
            ip_address=devices[0].ip_address,
            vlan_label=f"VLAN {vlan10.vlan_id} - {vlan10.name}",
            hardware_specs=devices[0].hardware_summary,
            title="VPN split-tunnel and ERP client certificate renewal needed",
            description="Finance workstation prompts for expired client cert when launching quarterly audit export tool.",
            requester="Sarah Morgan",
            department="Finance",
            source="Client Web Portal",
            category="Software / Login Access",
            priority="Medium",
            status="Open",
            technician_notes="RDP into FIN-WS-01 and run gpupdate /force + certutil -pulse.",
            activity_log=json.dumps([
                {"ts": (now - timedelta(hours=5)).strftime("%Y-%m-%d %H:%M UTC"), "actor": "Sarah Morgan", "action": "Submitted access request via User Portal."}
            ]),
            created_at=now - timedelta(hours=5),
            updated_at=now - timedelta(hours=5),
        ),
        Ticket(
            ticket_code="TCK-1004",
            device_id=devices[2].id,
            device_name=devices[2].hostname,
            ip_address=devices[2].ip_address,
            vlan_label=f"VLAN {vlan10.vlan_id} - {vlan10.name}",
            hardware_specs=devices[2].hardware_summary,
            title="Lobby printer intermittent IP conflict on VLAN 10",
            description="Print jobs stalled due to duplicate IP lease colliding with static address 192.168.10.50.",
            requester="Front Desk",
            department="Reception",
            source="Client Web Portal",
            category="Printer / Peripheral",
            priority="Low",
            status="Resolved",
            technician_notes="Added DHCP reservation for MAC EC:B1:D7:3C:4D:03 and verified clean print queue.",
            activity_log=json.dumps([
                {"ts": (now - timedelta(days=1)).strftime("%Y-%m-%d %H:%M UTC"), "actor": "Local Admin", "action": "Marked Resolved after DHCP reservation and test print."},
                {"ts": (now - timedelta(days=1, hours=2)).strftime("%Y-%m-%d %H:%M UTC"), "actor": "Reception Desk", "action": "Logged duplicate IP issue on PRN-LOBBY-01."},
            ]),
            created_at=now - timedelta(days=1, hours=2),
            updated_at=now - timedelta(days=1),
        ),
    ]
    db.add_all(tickets)
    db.commit()
    return True


def main():
    ensure_schema()
    db = SessionLocal()
    try:
        seeded = seed_data(db)
        if seeded:
            print("Seeded 2 VLANs, 6 devices (with specs), 4 IT technicians, and 4 received tickets successfully.")
        else:
            print("Database already contains data; skipping seed.")
    finally:
        db.close()


if __name__ == "__main__":
    main()
