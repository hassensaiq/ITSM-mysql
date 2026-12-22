import ipaddress
from io import BytesIO
from typing import Dict, Iterable, List, Optional

from openpyxl import Workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter

from app.models import Device, IPAddress, Ticket, VLAN


def _ip_sort_tuple(ip_str: str) -> tuple:
    try:
        return (0, int(ipaddress.ip_address(ip_str)))
    except ValueError:
        return (1, ip_str)

HEADERS = [
    "IP Address",
    "VLAN",
    "Hostname",
    "MAC Address",
    "Device Type",
    "Manufacturer/Model",
    "Serial Number",
    "OS Version",
    "CPU",
    "RAM (GB)",
    "Storage (GB)",
    "Last Logged-in User",
    "Status",
    "Last Scanned Timestamp",
    "Switch / Port",
    "Switch VLAN",
    "Port Last Seen",
]

TICKET_HEADERS = [
    "Ticket ID",
    "Status",
    "Priority",
    "Category",
    "Subject",
    "Assigned Technician",
    "Assigned At",
    "Affected Device",
    "IP Address",
    "VLAN",
    "Requester",
    "Department",
    "Source",
    "Manager Instructions",
    "Hardware Specs Snapshot",
    "Description",
    "Technician Notes",
    "Created At",
    "Updated At",
]


def _format_storage(device: Device) -> str:
    if device.storage_total_gb is None:
        return ""
    if device.storage_free_gb is not None:
        return f"{device.storage_free_gb:.1f} free / {device.storage_total_gb:.1f} GB"
    return f"{device.storage_total_gb:.1f} GB"


def _format_cpu(device: Device) -> str:
    if not device.cpu_model:
        return ""
    if device.cpu_cores:
        return f"{device.cpu_model} ({device.cpu_cores} cores)"
    return device.cpu_model


def _format_os(device: Device) -> str:
    if not device.os_firmware:
        return ""
    if device.os_build:
        return f"{device.os_firmware} (Build {device.os_build})"
    return device.os_firmware


def _style_sheet(ws, headers: List[str], rows_data: List[List[object]], status_col: int) -> None:
    header_fill = PatternFill(start_color="0A192F", end_color="0A192F", fill_type="solid")
    header_font = Font(name="Calibri", size=11, bold=True, color="FFFFFF")
    zebra_fill = PatternFill(start_color="F2F7FC", end_color="F2F7FC", fill_type="solid")
    thin_side = Side(style="thin", color="CBD5E1")
    cyan_bottom = Side(style="medium", color="00B4F0")
    cell_border = Border(left=thin_side, right=thin_side, top=thin_side, bottom=thin_side)
    header_border = Border(left=thin_side, right=thin_side, top=thin_side, bottom=cyan_bottom)

    good_font = Font(name="Calibri", size=10, bold=True, color="047857")
    bad_font = Font(name="Calibri", size=10, bold=True, color="BE123C")
    warn_font = Font(name="Calibri", size=10, bold=True, color="B45309")
    default_font = Font(name="Calibri", size=10, color="0A192F")

    ws.append(headers)
    ws.row_dimensions[1].height = 25
    for col_idx in range(1, len(headers) + 1):
        cell = ws.cell(row=1, column=col_idx)
        cell.fill = header_fill
        cell.font = header_font
        cell.alignment = Alignment(horizontal="left", vertical="center")
        cell.border = header_border

    for row_idx, row_vals in enumerate(rows_data, start=2):
        ws.append(row_vals)
        ws.row_dimensions[row_idx].height = 20
        is_zebra = row_idx % 2 == 1
        for col_idx in range(1, len(headers) + 1):
            cell = ws.cell(row=row_idx, column=col_idx)
            cell.border = cell_border
            cell.alignment = Alignment(horizontal="left", vertical="center")
            if is_zebra:
                cell.fill = zebra_fill
            if col_idx == status_col:
                val = str(cell.value or "")
                if val in ("Online", "Used", "Resolved"):
                    cell.font = good_font
                elif val in ("Offline", "Open", "Critical", "Urgent"):
                    cell.font = bad_font
                elif val in ("In Progress", "Assigned", "Reserved", "High"):
                    cell.font = warn_font
                else:
                    cell.font = default_font
            else:
                cell.font = default_font

    ws.freeze_panes = "A2"
    if rows_data:
        ws.auto_filter.ref = f"A1:{get_column_letter(len(headers))}{len(rows_data) + 1}"

    for col_idx, header in enumerate(headers, start=1):
        max_len = len(header)
        for r in range(2, len(rows_data) + 2):
            val = ws.cell(row=r, column=col_idx).value
            if val is not None:
                max_len = max(max_len, len(str(val)))
        ws.column_dimensions[get_column_letter(col_idx)].width = min(max(max_len + 4, 13), 48)


def build_inventory_workbook(
    devices: Iterable[Device],
    discovered_ips: Optional[Iterable[IPAddress]] = None,
    vlan: Optional[VLAN] = None,
    sheet_title: str = "Network Inventory",
) -> bytes:
    """Build a styled .xlsx workbook of network assets & hardware specs + VLAN Summary tab."""
    wb = Workbook()
    ws = wb.active
    ws.title = sheet_title[:31]

    device_list = sorted(
        list(devices),
        key=lambda d: (d.vlan.vlan_id if d.vlan else 9999, _ip_sort_tuple(d.ip_address)),
    )

    rows_data: List[List[object]] = []
    seen_ips = set()
    vlan_agg: Dict[str, Dict[str, object]] = {}

    for d in device_list:
        seen_ips.add(d.ip_address)
        vlan_str = f"VLAN {d.vlan.vlan_id} - {d.vlan.name}" if d.vlan else (
            f"VLAN {vlan.vlan_id} - {vlan.name}" if vlan else "Unassigned"
        )
        mfr_model = d.manufacturer_model or d.vendor or ""
        ram_val = round(d.ram_gb, 1) if d.ram_gb is not None else ""
        ts = d.last_scanned or d.last_checked
        ts_str = ts.strftime("%Y-%m-%d %H:%M:%S UTC") if ts else ""
        sw_port_str = (
            f"{d.switch_name} — {d.switch_port}"
            if (d.switch_name and d.switch_port)
            else (d.switch_port or d.switch_name or "")
        )
        port_seen_str = d.port_last_seen_at.strftime("%Y-%m-%d %H:%M:%S UTC") if getattr(d, "port_last_seen_at", None) else ""

        rows_data.append(
            [
                d.ip_address,
                vlan_str,
                d.hostname,
                d.mac_address or "",
                d.device_type,
                mfr_model,
                d.serial_number or "",
                _format_os(d),
                _format_cpu(d),
                ram_val,
                _format_storage(d),
                d.logged_in_user or "",
                d.status,
                ts_str,
                sw_port_str,
                getattr(d, "switch_vlan", None) or "",
                port_seen_str,
            ]
        )

        bucket = vlan_agg.setdefault(
            vlan_str,
            {
                "subnet": d.vlan.subnet_cidr if d.vlan else (vlan.subnet_cidr if vlan else ""),
                "total": 0,
                "online": 0,
                "offline": 0,
                "full": 0,
                "fingerprinted": 0,
            },
        )
        bucket["total"] = int(bucket["total"]) + 1
        if d.status == "Online":
            bucket["online"] = int(bucket["online"]) + 1
        elif d.status == "Offline":
            bucket["offline"] = int(bucket["offline"]) + 1
        tier = getattr(d, "completeness_tier", "basic")
        if tier == "full":
            bucket["full"] = int(bucket["full"]) + 1
        elif tier == "partial":
            bucket["fingerprinted"] = int(bucket["fingerprinted"]) + 1

    if discovered_ips:
        vlan_str = f"VLAN {vlan.vlan_id} - {vlan.name}" if vlan else ""
        disc_sorted = sorted(list(discovered_ips), key=lambda r: _ip_sort_tuple(r.ip_address))
        for ip_rec in disc_sorted:
            if ip_rec.ip_address in seen_ips or ip_rec.status == "Available":
                continue
            ts_str = ip_rec.last_seen.strftime("%Y-%m-%d %H:%M:%S UTC") if ip_rec.last_seen else ""
            rows_data.append(
                [
                    ip_rec.ip_address,
                    vlan_str,
                    ip_rec.hostname or "",
                    ip_rec.mac_address or "",
                    "Discovered Host",
                    ip_rec.vendor or "",
                    "",
                    "",
                    "",
                    "",
                    "",
                    "",
                    ip_rec.status,
                    ts_str,
                    "",
                    "",
                    "",
                ]
            )

    _style_sheet(ws, HEADERS, rows_data, status_col=13)

    # Sheet 2: Executive VLAN Summary
    if vlan_agg:
        ws2 = wb.create_sheet(title="VLAN Summary")
        summary_headers = [
            "VLAN",
            "Subnet CIDR",
            "Total Assets",
            "Online",
            "Offline",
            "Full Hardware Specs",
            "OS / Vendor Fingerprinted",
            "Enriched Coverage (%)",
        ]
        summary_rows: List[List[object]] = []
        for v_label, st in vlan_agg.items():
            tot = int(st["total"])
            enriched = int(st["full"]) + int(st["fingerprinted"])
            cov = round((enriched / tot) * 100, 1) if tot else 0.0
            summary_rows.append(
                [
                    v_label,
                    st["subnet"],
                    tot,
                    st["online"],
                    st["offline"],
                    st["full"],
                    st["fingerprinted"],
                    f"{cov}%",
                ]
            )
        _style_sheet(ws2, summary_headers, summary_rows, status_col=0)

    buf = BytesIO()
    wb.save(buf)
    return buf.getvalue()


def build_tickets_workbook(
    tickets: Iterable[Ticket],
    sheet_title: str = "Support Tickets",
) -> bytes:
    """Build a styled .xlsx workbook of received support and device tickets."""
    wb = Workbook()
    ws = wb.active
    ws.title = sheet_title[:31]

    rows_data: List[List[object]] = []
    for t in tickets:
        rows_data.append(
            [
                t.ticket_code,
                t.status,
                t.priority,
                t.category,
                t.title,
                t.assigned_name or "Unassigned",
                t.assigned_at.strftime("%Y-%m-%d %H:%M:%S UTC") if t.assigned_at else "",
                t.device_name or "",
                t.ip_address or "",
                t.vlan_label or "",
                t.requester or "",
                t.department or "",
                t.source or "",
                t.manager_instructions or "",
                t.hardware_specs or "",
                t.description or "",
                t.technician_notes or "",
                t.created_at.strftime("%Y-%m-%d %H:%M:%S UTC") if t.created_at else "",
                t.updated_at.strftime("%Y-%m-%d %H:%M:%S UTC") if t.updated_at else "",
            ]
        )

    _style_sheet(ws, TICKET_HEADERS, rows_data, status_col=2)
    buf = BytesIO()
    wb.save(buf)
    return buf.getvalue()
