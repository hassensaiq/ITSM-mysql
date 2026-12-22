"""IP Phone asset inventory API routes with RBAC and immutable audit logging."""

import asyncio
import csv
import io
import ipaddress
import json
import socket
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

from fastapi import APIRouter, Body, Depends, File, HTTPException, Query, Request, UploadFile, status
from fastapi.responses import StreamingResponse
from sqlalchemy import func, or_
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Query as SAQuery, Session

from app.core.security import log_audit_event, require_roles
from app.database import get_db
from app.models import IpPhone, Ticket, utcnow
from app.schemas.ip_phones import (
    IpPhoneCreate,
    IpPhoneDetailOut,
    IpPhoneLinkedTicketOut,
    IpPhoneOut,
    IpPhoneUpdate,
    normalize_mac_address,
)

router = APIRouter(prefix="/api", tags=["ip-phones"])


def build_ip_phones_query(
    db: Session,
    q: Optional[str] = None,
    department: Optional[str] = None,
    voice_vlan: Optional[str] = None,
    switch_name: Optional[str] = None,
    registration_status: Optional[str] = None,
) -> SAQuery:
    query = db.query(IpPhone)
    if q and q.strip():
        raw_q = q.strip()
        like = f"%{raw_q}%"
        clauses = [
            IpPhone.extension.ilike(like),
            IpPhone.display_name.ilike(like),
            IpPhone.mac_address.ilike(like),
            IpPhone.ip_address.ilike(like),
        ]
        norm_q = normalize_mac_address(raw_q)
        if norm_q and norm_q != raw_q.upper():
            clauses.append(IpPhone.mac_address.ilike(f"%{norm_q}%"))
        hex_q = "".join(ch for ch in raw_q if ch in "0123456789abcdefABCDEF").upper()
        if len(hex_q) >= 4 and all(ch in "0123456789abcdefABCDEF:-." for ch in raw_q):
            clauses.append(func.replace(IpPhone.mac_address, ":", "").ilike(f"%{hex_q}%"))
        query = query.filter(or_(*clauses))

    if department and department.strip() and department.strip().lower() != "all":
        query = query.filter(IpPhone.department == department.strip())
    if voice_vlan and voice_vlan.strip() and voice_vlan.strip().lower() != "all":
        query = query.filter(IpPhone.voice_vlan == voice_vlan.strip())
    if switch_name and switch_name.strip() and switch_name.strip().lower() != "all":
        query = query.filter(IpPhone.switch_name == switch_name.strip())
    if registration_status and registration_status.strip() and registration_status.strip().lower() != "all":
        query = query.filter(IpPhone.registration_status == registration_status.strip().lower())

    return query.order_by(IpPhone.extension.asc(), IpPhone.id.asc())


def _infer_phone_vendor_from_http(banner: str) -> Tuple[bool, Optional[str]]:
    """Detect IP phone HTTP server banners while excluding PBX controllers/routers."""
    low = (banner or "").lower()
    if not low:
        return False, None
    # Skip known PBX controllers/gateways rather than desk handsets
    if "goahead-webs" in low or "log_off_page.htm" in low or low.startswith("nginx"):
        return False, None
    if "mini_httpd" in low:
        return True, "Alcatel-Lucent"
    if "yealink" in low:
        return True, "Yealink"
    if "grandstream" in low:
        return True, "Grandstream"
    if "cisco" in low or "sip" in low:
        return True, "Cisco"
    if "polycom" in low or "avaya" in low or "fanvil" in low or "snom" in low:
        return True, "VoIP Phone"
    return False, None


async def _probe_single_phone_ip(ip: str, sem: asyncio.Semaphore) -> Optional[Dict[str, Any]]:
    async with sem:
        loop = asyncio.get_running_loop()

        def _check_sync() -> Optional[Dict[str, Any]]:
            banner = ""
            port80_open = False
            try:
                sock = socket.create_connection((ip, 80), timeout=0.9)
                port80_open = True
                sock.settimeout(1.0)
                sock.sendall(f"GET / HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode("ascii"))
                raw = sock.recv(1024).decode("utf-8", errors="ignore")
                sock.close()
                lines = []
                for ln in raw.splitlines():
                    ll = ln.lower()
                    if ll.startswith("server:") or ll.startswith("location:") or "<title>" in ll:
                        lines.append(ln.strip())
                banner = " | ".join(lines) or (raw.splitlines()[0] if raw else "")
            except Exception:
                banner = ""

            if port80_open:
                is_phone, vendor = _infer_phone_vendor_from_http(banner)
                if is_phone:
                    info: Dict[str, Any] = {
                        "ip": ip,
                        "vendor": vendor or "IP Phone",
                        "banner": banner[:240],
                    }
                    # Check public read-only SIP account status endpoint if exposed by handset
                    try:
                        req = urllib.request.Request(f"http://{ip}/cgi-bin/api-get_accounts")
                        with urllib.request.urlopen(req, timeout=1.2) as resp:
                            if resp.status == 200:
                                raw_json = resp.read(8192).decode("utf-8", errors="ignore")
                                parsed = json.loads(raw_json)
                                body = parsed.get("body") if isinstance(parsed, dict) else None
                                if parsed.get("response") == "success" and isinstance(body, list) and body:
                                    acct = next((a for a in body if isinstance(a, dict) and a.get("reg") == 1), body[0])
                                    if isinstance(acct, dict):
                                        sip_id = str(acct.get("sip_id") or "").strip()
                                        disp = str(acct.get("name") or "").strip()
                                        sip_srv = str(acct.get("sip_server") or "").strip()
                                        reg_flag = acct.get("reg")
                                        info["vendor"] = "Grandstream"
                                        if sip_id:
                                            info["extension"] = sip_id[:32]
                                        if disp:
                                            info["display_name"] = disp[:128]
                                        if sip_srv:
                                            info["sip_server"] = sip_srv
                                        if reg_flag is not None:
                                            info["reg_status"] = "online" if int(reg_flag) == 1 else "unregistered"
                    except Exception:
                        pass
                    return info
                return None

            # Fallback check: SIP TCP 5060
            try:
                sip_sock = socket.create_connection((ip, 5060), timeout=0.5)
                sip_sock.close()
                return {"ip": ip, "vendor": "SIP Phone", "banner": "TCP/5060"}
            except Exception:
                return None

        return await loop.run_in_executor(None, _check_sync)


async def scan_voice_subnet(subnet_cidr: str) -> List[Dict[str, Any]]:
    net = ipaddress.ip_network(subnet_cidr.strip(), strict=False)
    hosts = [str(ip) for ip in net.hosts()]
    if len(hosts) > 1024:
        raise HTTPException(status_code=400, detail="Subnet too large (maximum 1024 hosts per scan).")
    sem = asyncio.Semaphore(64)
    results = await asyncio.gather(*[_probe_single_phone_ip(ip, sem) for ip in hosts])
    return [r for r in results if r is not None]


@router.post("/ip-phones/scan")
async def scan_ip_phones_subnet(
    request: Request,
    payload: Dict[str, Any] = Body(default={}),
    current_user: Dict[str, Any] = Depends(require_roles("admin", "manager", "technician")),
    db: Session = Depends(get_db),
):
    """Read-only VoIP subnet discovery (HTTP/SIP) that populates & updates ip_phones."""
    raw_cidr = str(payload.get("subnet_cidr") or "10.24.0.0/24").strip()
    voice_vlan = str(payload.get("voice_vlan") or "12").strip()[:32]
    try:
        net = ipaddress.ip_network(raw_cidr, strict=False)
    except ValueError:
        raise HTTPException(status_code=400, detail=f"Invalid subnet CIDR: '{raw_cidr}'")

    discovered = await scan_voice_subnet(str(net))
    discovered_map = {d["ip"]: d for d in discovered}
    now = utcnow()

    created_count = 0
    updated_online = 0
    marked_offline = 0

    existing_phones = db.query(IpPhone).all()
    by_ip = {p.ip_address: p for p in existing_phones if p.ip_address}
    by_ext = {p.extension: p for p in existing_phones}

    for ip_addr, info in discovered_map.items():
        existing = by_ip.get(ip_addr)
        disc_ext = (info.get("extension") or "").strip()
        disc_name = (info.get("display_name") or "").strip()
        disc_reg = info.get("reg_status") or "online"
        disc_srv = info.get("sip_server") or ""

        if existing is not None:
            existing.registration_status = disc_reg
            existing.last_seen_at = now
            if not existing.voice_vlan and voice_vlan:
                existing.voice_vlan = voice_vlan
            if info.get("vendor") and (not existing.vendor or existing.vendor == "Alcatel-Lucent"):
                existing.vendor = info["vendor"]
            # Upgrade placeholder IP-as-extension rows when real SIP extension is discovered
            if disc_ext and existing.extension == ip_addr:
                cand_ext = disc_ext
                if cand_ext in by_ext and by_ext[cand_ext].id != existing.id:
                    cand_ext = f"{disc_ext}-{ip_addr.split('.')[-1]}"[:32]
                if cand_ext not in by_ext:
                    by_ext.pop(existing.extension, None)
                    existing.extension = cand_ext
                    by_ext[cand_ext] = existing
            if disc_name and (
                not existing.display_name
                or existing.display_name.endswith(f"({ip_addr})")
            ):
                existing.display_name = disc_name[:128]
            if disc_srv and (not existing.notes or existing.notes.startswith("Auto-discovered on ")):
                existing.notes = f"SIP Server: {disc_srv}"
            updated_online += 1
        else:
            vendor = info.get("vendor") or "IP Phone"
            ext_val = disc_ext or ip_addr
            if ext_val in by_ext:
                ext_val = f"{ext_val}-{ip_addr.split('.')[-1]}"[:32]
            if ext_val in by_ext:
                ext_val = f"V{voice_vlan}-{ip_addr.split('.')[-1]}"[:32]
            disp_val = disc_name or (f"Ext {ext_val}" if disc_ext else f"{vendor} ({ip_addr})")
            note_val = f"SIP Server: {disc_srv}" if disc_srv else f"Auto-discovered on {net} ({info.get('banner') or 'HTTP/SIP'})"
            phone = IpPhone(
                extension=ext_val[:32],
                display_name=disp_val[:128],
                vendor=vendor[:64],
                mac_address="Pending (L3)",
                ip_address=ip_addr,
                voice_vlan=voice_vlan or None,
                poe_status="unknown",
                registration_status=disc_reg,
                last_seen_at=now,
                notes=note_val,
            )
            db.add(phone)
            by_ext[phone.extension] = phone
            created_count += 1

    for phone in existing_phones:
        if not phone.ip_address:
            continue
        try:
            ip_obj = ipaddress.ip_address(phone.ip_address)
        except ValueError:
            continue
        if ip_obj in net and phone.ip_address not in discovered_map:
            if phone.registration_status != "offline":
                phone.registration_status = "offline"
                marked_offline += 1

    db.commit()
    log_audit_event(
        db,
        "IP_PHONE_SUBNET_SCANNED",
        user=current_user,
        request=request,
        resource_path=str(net),
        status="success",
        details={
            "subnet_cidr": str(net),
            "voice_vlan": voice_vlan,
            "discovered_total": len(discovered),
            "created": created_count,
            "updated_online": updated_online,
            "marked_offline": marked_offline,
        },
    )
    return {
        "ok": True,
        "subnet_cidr": str(net),
        "voice_vlan": voice_vlan,
        "discovered_total": len(discovered),
        "created": created_count,
        "updated_online": updated_online,
        "marked_offline": marked_offline,
    }


@router.post("/ip-phones/import-csv")
async def import_ip_phones_csv(
    request: Request,
    file: UploadFile = File(...),
    current_user: Dict[str, Any] = Depends(require_roles("admin", "manager", "technician")),
    db: Session = Depends(get_db),
):
    """Bulk import/upsert IP phones from a PBX/spreadsheet CSV file."""
    raw_bytes = await file.read(5 * 1024 * 1024 + 1)
    if len(raw_bytes) > 5 * 1024 * 1024:
        raise HTTPException(status_code=400, detail="CSV file exceeds 5 MB limit.")
    text_data = raw_bytes.decode("utf-8-sig", errors="replace")
    reader = csv.DictReader(io.StringIO(text_data))
    if not reader.fieldnames:
        raise HTTPException(status_code=400, detail="CSV file is empty or missing a header row.")

    def _pick(row_norm: Dict[str, str], *aliases: str) -> str:
        for a in aliases:
            val = row_norm.get(a)
            if val is not None and str(val).strip():
                return str(val).strip()
        return ""

    existing_all = db.query(IpPhone).all()
    by_ext = {p.extension: p for p in existing_all}
    by_ip = {p.ip_address: p for p in existing_all if p.ip_address}
    by_mac = {
        p.mac_address: p
        for p in existing_all
        if p.mac_address and not p.mac_address.lower().startswith("pending")
    }

    created = 0
    updated = 0
    skipped = 0
    errors: List[str] = []

    for row_idx, raw_row in enumerate(reader, start=2):
        row_norm = {
            (k or "").strip().lower().replace(" ", "_"): (v or "").strip()
            for k, v in raw_row.items()
            if k is not None
        }
        ext = _pick(row_norm, "extension", "ext", "dir_num", "directory_number", "number")
        name = _pick(row_norm, "display_name", "name", "user", "desk", "station", "user_name")
        ip_addr = _pick(row_norm, "ip_address", "ip", "host_ip")
        mac_raw = _pick(row_norm, "mac_address", "mac")
        mac_norm = normalize_mac_address(mac_raw) if mac_raw else "Pending (L3)"

        if not ext and not ip_addr:
            skipped += 1
            continue
        if not ext:
            ext = ip_addr
        if not name:
            name = f"Ext {ext}"

        dept = _pick(row_norm, "department", "dept") or None
        vendor = _pick(row_norm, "vendor", "manufacturer") or None
        model = _pick(row_norm, "model", "set_type") or None
        serial = _pick(row_norm, "serial_number", "serial") or None
        voice_vlan = _pick(row_norm, "voice_vlan", "vlan", "vlan_id") or None
        sw_name = _pick(row_norm, "switch_name", "switch") or None
        sw_port = _pick(row_norm, "switch_port", "port") or None
        poe = (_pick(row_norm, "poe_status", "poe") or "unknown").lower()
        if poe not in ("up", "down", "unknown"):
            poe = "unknown"
        reg = (_pick(row_norm, "registration_status", "status") or "unknown").lower()
        if reg not in ("online", "offline", "unregistered", "unknown"):
            reg = "unknown"
        notes = _pick(row_norm, "notes", "note") or None

        target = (
            by_ext.get(ext)
            or (by_mac.get(mac_norm) if mac_norm != "Pending (L3)" else None)
            or (by_ip.get(ip_addr) if ip_addr else None)
        )
        try:
            if target is not None:
                if ext != target.extension and ext not in by_ext:
                    by_ext.pop(target.extension, None)
                    target.extension = ext[:32]
                    by_ext[target.extension] = target
                if name:
                    target.display_name = name[:128]
                if dept is not None:
                    target.department = dept[:128]
                if vendor is not None:
                    target.vendor = vendor[:64]
                if model is not None:
                    target.model = model[:64]
                if serial is not None:
                    target.serial_number = serial[:128]
                if mac_raw:
                    target.mac_address = mac_norm[:32]
                if ip_addr:
                    target.ip_address = ip_addr[:45]
                if voice_vlan is not None:
                    target.voice_vlan = voice_vlan[:32]
                if sw_name is not None:
                    target.switch_name = sw_name[:128]
                if sw_port is not None:
                    target.switch_port = sw_port[:64]
                if poe != "unknown":
                    target.poe_status = poe
                if reg != "unknown":
                    target.registration_status = reg
                if notes is not None:
                    target.notes = notes
                target.updated_at = utcnow()
                updated += 1
            else:
                phone = IpPhone(
                    extension=ext[:32],
                    display_name=name[:128],
                    department=dept[:128] if dept else None,
                    vendor=vendor[:64] if vendor else None,
                    model=model[:64] if model else None,
                    serial_number=serial[:128] if serial else None,
                    mac_address=mac_norm[:32],
                    ip_address=ip_addr[:45] if ip_addr else None,
                    voice_vlan=voice_vlan[:32] if voice_vlan else None,
                    switch_name=sw_name[:128] if sw_name else None,
                    switch_port=sw_port[:64] if sw_port else None,
                    poe_status=poe,
                    registration_status=reg,
                    notes=notes,
                )
                db.add(phone)
                by_ext[phone.extension] = phone
                if phone.ip_address:
                    by_ip[phone.ip_address] = phone
                created += 1
        except Exception as exc:
            errors.append(f"Row {row_idx}: {exc}")

    db.commit()
    log_audit_event(
        db,
        "IP_PHONE_CSV_IMPORTED",
        user=current_user,
        request=request,
        resource_path=file.filename or "import.csv",
        status="success",
        details={"created": created, "updated": updated, "skipped": skipped, "errors": len(errors)},
    )
    return {"ok": True, "created": created, "updated": updated, "skipped": skipped, "errors": errors[:20]}


@router.get("/ip-phones", response_model=List[IpPhoneOut])
def list_ip_phones(
    q: Optional[str] = Query(default=None),
    department: Optional[str] = Query(default=None),
    voice_vlan: Optional[str] = Query(default=None),
    switch_name: Optional[str] = Query(default=None),
    registration_status: Optional[str] = Query(default=None),
    _user: Dict[str, Any] = Depends(require_roles("admin", "manager", "technician", "viewer")),
    db: Session = Depends(get_db),
):
    """Search and filter the IP phone directory (all authenticated roles)."""
    rows = build_ip_phones_query(
        db,
        q=q,
        department=department,
        voice_vlan=voice_vlan,
        switch_name=switch_name,
        registration_status=registration_status,
    ).all()
    return [IpPhoneOut.model_validate(row) for row in rows]


@router.get("/ip-phones/export")
def export_ip_phones_csv(
    q: Optional[str] = Query(default=None),
    department: Optional[str] = Query(default=None),
    voice_vlan: Optional[str] = Query(default=None),
    switch_name: Optional[str] = Query(default=None),
    registration_status: Optional[str] = Query(default=None),
    _user: Dict[str, Any] = Depends(require_roles("admin", "manager", "technician")),
    db: Session = Depends(get_db),
):
    """Export filtered IP phone directory as CSV (Admin, Manager, Technician)."""
    rows = build_ip_phones_query(
        db,
        q=q,
        department=department,
        voice_vlan=voice_vlan,
        switch_name=switch_name,
        registration_status=registration_status,
    ).all()

    def _csv_iter():
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            [
                "id",
                "extension",
                "display_name",
                "department",
                "vendor",
                "model",
                "serial_number",
                "mac_address",
                "ip_address",
                "voice_vlan",
                "switch_name",
                "switch_port",
                "poe_status",
                "registration_status",
                "last_seen_at",
                "notes",
            ]
        )
        yield buf.getvalue()
        buf.seek(0)
        buf.truncate(0)

        for p in rows:
            writer.writerow(
                [
                    p.id,
                    p.extension,
                    p.display_name,
                    p.department or "",
                    p.vendor or "",
                    p.model or "",
                    p.serial_number or "",
                    p.mac_address,
                    p.ip_address or "",
                    p.voice_vlan or "",
                    p.switch_name or "",
                    p.switch_port or "",
                    p.poe_status or "",
                    p.registration_status,
                    p.last_seen_at.isoformat() if p.last_seen_at else "",
                    p.notes or "",
                ]
            )
            yield buf.getvalue()
            buf.seek(0)
            buf.truncate(0)

    return StreamingResponse(
        _csv_iter(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="nettrack_ip_phones.csv"'},
    )


@router.get("/ip-phones/{phone_id}", response_model=IpPhoneDetailOut)
def get_ip_phone(
    phone_id: int,
    _user: Dict[str, Any] = Depends(require_roles("admin", "manager", "technician", "viewer")),
    db: Session = Depends(get_db),
):
    """Return IP phone asset details and recent linked support tickets."""
    phone = db.query(IpPhone).filter(IpPhone.id == phone_id).first()
    if not phone:
        raise HTTPException(status_code=404, detail="IP phone not found")

    recent = (
        db.query(Ticket)
        .filter(Ticket.ip_phone_id == phone_id)
        .order_by(Ticket.created_at.desc(), Ticket.id.desc())
        .limit(20)
        .all()
    )
    out = IpPhoneOut.model_validate(phone).model_dump()
    out["recent_tickets"] = [IpPhoneLinkedTicketOut.model_validate(t) for t in recent]
    return IpPhoneDetailOut(**out)


@router.post("/ip-phones", response_model=IpPhoneOut, status_code=status.HTTP_201_CREATED)
def create_ip_phone(
    payload: IpPhoneCreate,
    request: Request,
    current_user: Dict[str, Any] = Depends(require_roles("admin", "manager", "technician")),
    db: Session = Depends(get_db),
):
    """Create a new IP phone record and log IP_PHONE_CREATED."""
    existing = db.query(IpPhone).filter(IpPhone.extension == payload.extension).first()
    if existing:
        raise HTTPException(
            status_code=409,
            detail=f"Extension '{payload.extension}' already exists.",
        )

    phone = IpPhone(
        extension=payload.extension,
        display_name=payload.display_name,
        department=payload.department,
        vendor=payload.vendor,
        model=payload.model,
        serial_number=payload.serial_number,
        mac_address=payload.mac_address,
        ip_address=payload.ip_address,
        voice_vlan=payload.voice_vlan,
        switch_name=payload.switch_name,
        switch_port=payload.switch_port,
        poe_status=payload.poe_status or "unknown",
        registration_status=payload.registration_status or "unknown",
        last_seen_at=payload.last_seen_at,
        notes=payload.notes,
    )
    try:
        db.add(phone)
        db.commit()
        db.refresh(phone)
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail=f"Extension '{payload.extension}' already exists.",
        )

    log_audit_event(
        db,
        "IP_PHONE_CREATED",
        user=current_user,
        request=request,
        target_hostname=phone.display_name,
        target_ip=phone.ip_address,
        resource_path=f"ext:{phone.extension}",
        status="success",
        details={
            "ip_phone_id": phone.id,
            "extension": phone.extension,
            "mac_address": phone.mac_address,
            "voice_vlan": phone.voice_vlan,
        },
    )
    return IpPhoneOut.model_validate(phone)


@router.put("/ip-phones/{phone_id}", response_model=IpPhoneOut)
def update_ip_phone(
    phone_id: int,
    payload: IpPhoneUpdate,
    request: Request,
    current_user: Dict[str, Any] = Depends(require_roles("admin", "manager", "technician")),
    db: Session = Depends(get_db),
):
    """Update an existing IP phone record and log IP_PHONE_UPDATED."""
    phone = db.query(IpPhone).filter(IpPhone.id == phone_id).first()
    if not phone:
        raise HTTPException(status_code=404, detail="IP phone not found")

    updates = payload.model_dump(exclude_unset=True)
    if "extension" in updates and updates["extension"] and updates["extension"] != phone.extension:
        conflict = (
            db.query(IpPhone)
            .filter(IpPhone.extension == updates["extension"], IpPhone.id != phone_id)
            .first()
        )
        if conflict:
            raise HTTPException(
                status_code=409,
                detail=f"Extension '{updates['extension']}' is already assigned to another phone.",
            )

    changed_fields: Dict[str, Any] = {}
    for field, val in updates.items():
        old_val = getattr(phone, field)
        if old_val != val:
            changed_fields[field] = {"old": str(old_val) if old_val is not None else None, "new": str(val) if val is not None else None}
            setattr(phone, field, val)

    phone.updated_at = utcnow()
    try:
        db.commit()
        db.refresh(phone)
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="Duplicate IP phone extension.")

    log_audit_event(
        db,
        "IP_PHONE_UPDATED",
        user=current_user,
        request=request,
        target_hostname=phone.display_name,
        target_ip=phone.ip_address,
        resource_path=f"ext:{phone.extension}",
        status="success",
        details={
            "ip_phone_id": phone.id,
            "extension": phone.extension,
            "changed": changed_fields,
        },
    )
    return IpPhoneOut.model_validate(phone)


@router.delete("/ip-phones/{phone_id}")
def delete_ip_phone(
    phone_id: int,
    request: Request,
    current_user: Dict[str, Any] = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
):
    """Delete an IP phone record (Admin only) and log IP_PHONE_DELETED."""
    phone = db.query(IpPhone).filter(IpPhone.id == phone_id).first()
    if not phone:
        raise HTTPException(status_code=404, detail="IP phone not found")

    ext = phone.extension
    name = phone.display_name
    ip_addr = phone.ip_address
    db.delete(phone)
    db.commit()

    log_audit_event(
        db,
        "IP_PHONE_DELETED",
        user=current_user,
        request=request,
        target_hostname=name,
        target_ip=ip_addr,
        resource_path=f"ext:{ext}",
        status="success",
        details={"ip_phone_id": phone_id, "extension": ext, "display_name": name},
    )
    return {"ok": True, "deleted_id": phone_id}
