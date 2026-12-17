import json
import re
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import relationship, synonym

from app.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


# Runtime-configurable SLA target thresholds (minutes) inspired by Zammad
SLA_TARGET_MINUTES: Dict[str, int] = {
    "Critical": 30,
    "Urgent": 30,
    "High": 120,
    "Medium": 480,
    "Low": 1440,
}


def set_sla_targets(
    urgent_min: int = 30,
    high_min: int = 120,
    medium_min: int = 480,
    low_min: int = 1440,
) -> None:
    u = max(5, min(int(urgent_min), 10080))
    h = max(5, min(int(high_min), 10080))
    m = max(10, min(int(medium_min), 20160))
    lo = max(15, min(int(low_min), 43200))
    SLA_TARGET_MINUTES["Critical"] = u
    SLA_TARGET_MINUTES["Urgent"] = u
    SLA_TARGET_MINUTES["High"] = h
    SLA_TARGET_MINUTES["Medium"] = m
    SLA_TARGET_MINUTES["Low"] = lo


def parse_uptime_seconds(uptime_str: Optional[str]) -> Optional[int]:
    """Parse Windows, Linux, SNMP, or Cisco IOS uptime strings into total seconds."""
    if not uptime_str:
        return None
    s = uptime_str.strip().lower()
    if not s:
        return None
    total = 0
    matched = False
    patterns = [
        (r"(\d+)\s*(?:years?|yrs?|y\b)", 365 * 86400),
        (r"(\d+)\s*(?:weeks?|wks?|w\b)", 7 * 86400),
        (r"(\d+)\s*(?:days?|d\b)", 86400),
        (r"(\d+)\s*(?:hours?|hrs?|hr|h\b)", 3600),
        (r"(\d+)\s*(?:minutes?|mins?|min|m\b)", 60),
        (r"(\d+)\s*(?:seconds?|secs?|sec|s\b)", 1),
    ]
    for pat, mult in patterns:
        m = re.search(pat, s)
        if m:
            total += int(m.group(1)) * mult
            matched = True
    # Linux 'up 42 days, 3:14' hh:mm tail
    hm = re.search(r"(?:,\s*|\bup\s+)(\d{1,2}):(\d{2})\b", s)
    if hm:
        total += int(hm.group(1)) * 3600 + int(hm.group(2)) * 60
        matched = True
    return total if matched else None


class AppSetting(Base):
    __tablename__ = "app_settings"

    key = Column(String(80), primary_key=True)
    value = Column(String(255), nullable=False)


class VLAN(Base):
    __tablename__ = "vlans"

    id = Column(Integer, primary_key=True, index=True)
    vlan_id = Column(Integer, unique=True, nullable=False, index=True)
    name = Column(String(100), nullable=False)
    subnet_cidr = Column(String(50), nullable=False)
    gateway = Column(String(45), nullable=True)
    description = Column(Text, nullable=True)
    default_admin_user = Column(String(100), nullable=True)
    default_admin_password_enc = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    devices = relationship("Device", back_populates="vlan")
    ip_entries = relationship(
        "IPAddress", back_populates="vlan", cascade="all, delete-orphan"
    )

    @property
    def has_default_password(self) -> bool:
        return bool(self.default_admin_password_enc)


class IPAddress(Base):
    __tablename__ = "ip_addresses"
    __table_args__ = (
        UniqueConstraint("vlan_id", "ip_address", name="uq_vlan_ip"),
    )

    id = Column(Integer, primary_key=True, index=True)
    vlan_id = Column(
        Integer, ForeignKey("vlans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    ip_address = Column(String(45), nullable=False, index=True)
    status = Column(String(20), nullable=False, default="Available")  # Available, Used, Reserved
    mac_address = Column(String(32), nullable=True)
    vendor = Column(String(120), nullable=True)
    hostname = Column(String(120), nullable=True)
    open_ports = Column(String(120), nullable=True)
    note = Column(String(255), nullable=True)
    last_seen = Column(DateTime(timezone=True), nullable=True)

    vlan = relationship("VLAN", back_populates="ip_entries")


class Device(Base):
    __tablename__ = "devices"

    id = Column(Integer, primary_key=True, index=True)
    hostname = Column(String(120), nullable=False, index=True)
    device_type = Column(String(50), nullable=False, default="PC")
    ip_address = Column(String(45), nullable=False, index=True)
    mac_address = Column(String(32), nullable=True)
    vendor = Column(String(120), nullable=True)
    vlan_id = Column(
        Integer, ForeignKey("vlans.id", ondelete="SET NULL"), nullable=True, index=True
    )
    department_location = Column(String(120), nullable=True)
    os_firmware = Column(String(120), nullable=True)
    os_build = Column(String(120), nullable=True)
    domain_workgroup = Column(String(120), nullable=True)
    manufacturer = Column(String(120), nullable=True)
    model = Column(String(120), nullable=True)
    serial_number = Column(String(120), nullable=True)
    cpu_model = Column(String(160), nullable=True)
    cpu_cores = Column(Integer, nullable=True)
    ram_gb = Column(Float, nullable=True)
    storage_total_gb = Column(Float, nullable=True)
    storage_free_gb = Column(Float, nullable=True)
    disk_details = Column(Text, nullable=True)
    logged_in_user = Column(String(120), nullable=True)
    uptime = Column(String(120), nullable=True)
    open_ports = Column(String(120), nullable=True)

    status = Column(String(20), nullable=False, default="Unknown")  # Online, Offline, Unknown
    rdp_username = Column(String(100), nullable=True)
    admin_username = Column(String(100), nullable=True)
    admin_password_enc = Column(Text, nullable=True)
    ssh_port = Column(Integer, nullable=False, default=22)
    winrm_port = Column(Integer, nullable=False, default=5985)
    web_admin_url = Column(String(255), nullable=True)

    last_checked = Column(DateTime(timezone=True), nullable=True)
    last_scanned = Column(DateTime(timezone=True), nullable=True)
    last_scan_method = Column(String(40), nullable=True)
    last_scan_error = Column(String(255), nullable=True)
    installed_software = Column(Text, nullable=True)  # JSON array of {name, version, publisher}
    asset_tag = Column(String(60), nullable=True)
    purchase_date = Column(String(40), nullable=True)
    warranty_expiry = Column(String(40), nullable=True)
    printer_toner_pct = Column(Integer, nullable=True)
    printer_page_count = Column(Integer, nullable=True)
    switch_name = Column(String(120), nullable=True)
    switch_port = Column(String(80), nullable=True)
    ssl_cert_expiry = Column(String(30), nullable=True)
    ssl_cert_issuer = Column(String(160), nullable=True)
    tls_version = Column(String(30), nullable=True)
    security_risk = Column(String(20), nullable=True)  # Low, Medium, High
    security_findings = Column(Text, nullable=True)  # JSON list of findings
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    vlan = relationship("VLAN", back_populates="devices")
    tickets = relationship("Ticket", back_populates="device")
    events = relationship(
        "DeviceEvent",
        back_populates="device",
        cascade="all, delete-orphan",
        order_by="DeviceEvent.created_at.desc()",
    )

    @property
    def software_list(self) -> List[dict]:
        if not self.installed_software:
            return []
        try:
            parsed = json.loads(self.installed_software)
            return parsed if isinstance(parsed, list) else []
        except ValueError:
            return []

    @property
    def low_disk_alert(self) -> bool:
        if self.storage_total_gb and self.storage_free_gb is not None and self.storage_total_gb > 0:
            return (self.storage_free_gb / self.storage_total_gb) < 0.15
        return False

    @property
    def critical_disk_alert(self) -> bool:
        if self.storage_total_gb and self.storage_free_gb is not None and self.storage_total_gb > 0:
            return (self.storage_free_gb / self.storage_total_gb) < 0.10
        return False

    @property
    def active_drift_alerts(self) -> List[dict]:
        """Collect prominent Spec-Drift & Hardware Health badges (Critical Disk <10%, RAM drift, Switch Reboot)."""
        alerts: List[dict] = []
        if self.critical_disk_alert and self.storage_total_gb:
            pct = round((self.storage_free_gb / self.storage_total_gb) * 100, 1)
            alerts.append(
                {
                    "kind": "low_disk",
                    "severity": "critical",
                    "label": f"Critical Disk ({pct}% free)",
                    "summary": f"Free disk space dropped below 10%: {self.storage_free_gb:.1f} GB / {self.storage_total_gb:.1f} GB ({pct}% free)",
                }
            )
        cutoff = utcnow() - timedelta(days=14)
        seen_kinds = {a["kind"] for a in alerts}
        for ev in (self.events or []):
            if ev.event_type not in ("hardware", "reboot", "low_disk"):
                continue
            if ev.severity not in ("warning", "critical"):
                continue
            ts = ev.created_at
            if ts and ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)
            if ts and ts < cutoff:
                continue
            if ev.event_type == "low_disk" and "low_disk" in seen_kinds:
                continue
            label = (
                "Unexpected Reboot"
                if ev.event_type == "reboot"
                else "RAM / Spec Drift"
                if ev.event_type == "hardware"
                else "Low Disk Space"
            )
            alerts.append(
                {
                    "kind": ev.event_type,
                    "severity": ev.severity,
                    "label": label,
                    "summary": ev.summary,
                    "ts": ts.strftime("%m-%d %H:%M UTC") if ts else "",
                }
            )
            seen_kinds.add(ev.event_type)
            if len(alerts) >= 4:
                break
        return alerts

    @property
    def low_toner_alert(self) -> bool:
        return self.printer_toner_pct is not None and self.printer_toner_pct <= 20

    @property
    def security_finding_list(self) -> List[str]:
        if not self.security_findings:
            return []
        try:
            parsed = json.loads(self.security_findings)
            return [str(x) for x in parsed] if isinstance(parsed, list) else []
        except ValueError:
            return []

    @property
    def ssl_days_left(self) -> Optional[int]:
        if not self.ssl_cert_expiry:
            return None
        try:
            dt = datetime.strptime(self.ssl_cert_expiry.strip()[:10], "%Y-%m-%d").replace(tzinfo=timezone.utc)
            return int((dt - utcnow()).total_seconds() // 86400)
        except ValueError:
            return None

    @property
    def ssl_expiring_alert(self) -> bool:
        days = self.ssl_days_left
        return days is not None and days <= 30

    @property
    def has_saved_password(self) -> bool:
        return bool(self.admin_password_enc)

    @property
    def manufacturer_model(self) -> str:
        parts = [p for p in [self.manufacturer, self.model] if p]
        return " ".join(parts)

    @property
    def completeness_score(self) -> int:
        """Count how many of the 14 standard Excel inventory columns are populated."""
        fields = [
            self.ip_address,
            self.vlan_id,
            self.hostname if (self.hostname and not self.hostname.startswith("HOST-")) else None,
            self.mac_address,
            self.device_type if (self.device_type and self.device_type != "Other") else None,
            self.manufacturer_model or self.vendor,
            self.serial_number,
            self.os_firmware,
            self.cpu_model,
            self.ram_gb,
            self.storage_total_gb,
            self.logged_in_user,
            self.status if self.status in ("Online", "Offline") else None,
            self.last_scanned or self.last_checked,
        ]
        return sum(1 for v in fields if v is not None and str(v).strip() != "")

    @property
    def completeness_tier(self) -> str:
        if self.cpu_model or self.serial_number or self.ram_gb is not None:
            return "full"
        if self.os_firmware or self.manufacturer_model or self.vendor or self.mac_address:
            return "partial"
        return "basic"

    @property
    def completeness_label(self) -> str:
        tier = self.completeness_tier
        if tier == "full":
            return "Full Specs"
        if tier == "partial":
            return "Fingerprinted"
        return "Basic Discovery"

    @property
    def hardware_summary(self) -> str:
        lines = []
        if self.manufacturer_model:
            lines.append(f"Model: {self.manufacturer_model}")
        if self.serial_number:
            lines.append(f"Serial: {self.serial_number}")
        if self.os_firmware:
            os_str = self.os_firmware + (f" (Build {self.os_build})" if self.os_build else "")
            lines.append(f"OS: {os_str}")
        if self.cpu_model:
            cpu_str = self.cpu_model + (f" ({self.cpu_cores} cores)" if self.cpu_cores else "")
            lines.append(f"CPU: {cpu_str}")
        if self.ram_gb is not None:
            lines.append(f"RAM: {self.ram_gb:.1f} GB")
        if self.storage_total_gb is not None:
            free_str = f"{self.storage_free_gb:.1f} GB free / " if self.storage_free_gb is not None else ""
            lines.append(f"Storage: {free_str}{self.storage_total_gb:.1f} GB total")
        if self.logged_in_user:
            lines.append(f"Last User: {self.logged_in_user}")
        if self.mac_address:
            lines.append(f"MAC: {self.mac_address}")
        return " | ".join(lines)


class Ticket(Base):
    __tablename__ = "tickets"

    id = Column(Integer, primary_key=True, index=True)
    ticket_code = Column(String(20), unique=True, nullable=False, index=True)
    device_id = Column(
        Integer, ForeignKey("devices.id", ondelete="SET NULL"), nullable=True, index=True
    )
    device_name = Column(String(120), nullable=True)
    ip_address = Column(String(45), nullable=True)
    vlan_label = Column(String(100), nullable=True)
    hardware_specs = Column(Text, nullable=True)
    title = Column(String(200), nullable=False)
    description = Column(Text, nullable=True)
    requester = Column(String(120), nullable=True, default="IT Admin")
    department = Column(String(100), nullable=True)
    source = Column(String(60), nullable=True, default="Admin Console")
    category = Column(String(50), nullable=False, default="Other")
    priority = Column(String(20), nullable=False, default="Medium")
    status = Column(String(20), nullable=False, default="Open")
    technician_notes = Column(Text, nullable=True)
    manager_instructions = Column(Text, nullable=True)
    assigned_to_id = Column(
        Integer, ForeignKey("team_members.id", ondelete="SET NULL"), nullable=True, index=True
    )
    assigned_at = Column(DateTime(timezone=True), nullable=True)
    activity_log = Column(Text, nullable=True)  # JSON array of {ts, actor, action}
    attachment_filename = Column(String(255), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = Column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )

    device = relationship("Device", back_populates="tickets")
    assigned_member = relationship("TeamMember", back_populates="tickets")

    @property
    def assigned_name(self) -> Optional[str]:
        return self.assigned_member.full_name if self.assigned_member else None

    @property
    def sla_target_minutes(self) -> int:
        return SLA_TARGET_MINUTES.get(self.priority or "Medium", 480)

    @property
    def sla_target_hours(self) -> float:
        return round(self.sla_target_minutes / 60.0, 2)

    @property
    def sla_target_label(self) -> str:
        mins = self.sla_target_minutes
        if mins < 60:
            return f"{mins}m"
        hrs, rem = divmod(mins, 60)
        return f"{hrs}h {rem}m" if rem else f"{hrs}h"

    @property
    def age_minutes(self) -> float:
        if not self.created_at:
            return 0.0
        dt = self.created_at
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return max(0.0, (utcnow() - dt).total_seconds() / 60.0)

    @property
    def age_hours(self) -> float:
        return self.age_minutes / 60.0

    @property
    def sla_due_iso(self) -> str:
        if not self.created_at or self.status == "Resolved":
            return ""
        dt = self.created_at
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        due = dt + timedelta(minutes=self.sla_target_minutes)
        return due.isoformat()

    @property
    def sla_status(self) -> str:
        if self.status == "Resolved":
            return "resolved"
        ratio = self.age_minutes / max(self.sla_target_minutes, 1)
        if ratio >= 1.0:
            return "breached"
        if ratio >= 0.70:
            return "warning"
        return "ok"

    @property
    def sla_label(self) -> str:
        if self.status == "Resolved":
            return "Resolved"
        rem_min = self.sla_target_minutes - self.age_minutes
        if rem_min <= 0:
            over = int(round(abs(rem_min)))
            if over < 60:
                return f"Overdue {max(1, over)}m"
            hrs, mins = divmod(over, 60)
            if hrs < 24:
                return f"Overdue {hrs}h {mins}m" if mins else f"Overdue {hrs}h"
            days = hrs // 24
            return f"Overdue {days}d {hrs % 24}h"
        rem = int(round(rem_min))
        if rem < 60:
            return f"{max(1, rem)}m left"
        hrs, mins = divmod(rem, 60)
        if hrs < 24:
            return f"{hrs}h {mins}m left" if mins else f"{hrs}h left"
        return f"{rem / 1440.0:.1f}d left"

    @property
    def activity_entries(self) -> List[dict]:
        if not self.activity_log:
            return []
        try:
            parsed = json.loads(self.activity_log)
            return parsed if isinstance(parsed, list) else []
        except ValueError:
            return []

    def append_activity(self, action: str, actor: str = "Local Admin") -> None:
        entries = self.activity_entries
        entries.insert(
            0,
            {
                "ts": utcnow().strftime("%Y-%m-%d %H:%M UTC"),
                "actor": actor,
                "action": action,
            },
        )
        self.activity_log = json.dumps(entries[:30])


class DeviceEvent(Base):
    """Audit change history and proactive infrastructure alerts per device."""

    __tablename__ = "device_events"

    id = Column(Integer, primary_key=True, index=True)
    device_id = Column(
        Integer, ForeignKey("devices.id", ondelete="CASCADE"), nullable=True, index=True
    )
    event_type = Column(String(40), nullable=False, default="change")  # new_device, status, hardware, user, alert
    severity = Column(String(20), nullable=False, default="info")  # info, warning, critical
    summary = Column(String(255), nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False, index=True)

    device = relationship("Device", back_populates="events")


class KBArticle(Base):
    """Internal IT Knowledge Base for recurring fixes & hospital troubleshooting runbooks."""

    __tablename__ = "kb_articles"

    id = Column(Integer, primary_key=True, index=True)
    title = Column(String(180), nullable=False, index=True)
    category = Column(String(60), nullable=False, default="Other")
    symptoms = Column(Text, nullable=True)
    solution = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = Column(
        DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False
    )


class StaffUser(Base):
    """IT staff user accounts for role-based login access (Admin / Technician)."""

    __tablename__ = "staff_users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(60), unique=True, nullable=False, index=True)
    full_name = Column(String(120), nullable=False)
    role = Column(String(20), nullable=False, default="Technician")  # Admin, Technician
    password_hash = Column(Text, nullable=False)
    is_active = Column(Boolean, nullable=False, default=True)
    last_login_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class TeamMember(Base):
    """IT team technicians available for Manager Ticket Dispatch & workload tracking."""

    __tablename__ = "team_members"

    id = Column(Integer, primary_key=True, index=True)
    full_name = Column(String(120), nullable=False, index=True)
    role_specialty = Column(String(100), nullable=False, default="Desktop Support")
    email_or_ext = Column(String(120), nullable=True)
    telegram_chat_id = Column(String(60), nullable=True)
    is_active = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    role = synonym("role_specialty")
    email = synonym("email_or_ext")

    tickets = relationship("Ticket", back_populates="assigned_member")

    @property
    def initials(self) -> str:
        parts = [p for p in (self.full_name or "").strip().split() if p]
        if len(parts) >= 2:
            return (parts[0][0] + parts[1][0]).upper()
        if parts:
            return parts[0][:2].upper()
        return "IT"
