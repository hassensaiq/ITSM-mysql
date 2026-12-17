"""Lightweight pure-Python SNMPv2c (UDP 161) discovery & ARP walk helper.

Zero external binary or C-extension dependencies: implements minimal ASN.1 BER
encoding/decoding for SNMPv2c GET and GETNEXT (walk) requests to pull read-only
switch, router, and printer telemetry (sysDescr, sysName, sysUpTime, serial
numbers, printer toner/page counts, and cross-VLAN ARP tables).
"""

import random
import re
import socket
from typing import Dict, List, Optional, Sequence, Tuple, Union

SnmpValue = Union[str, int, bytes, None]


def _encode_length(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    chunks = []
    val = length
    while val:
        chunks.append(val & 0xFF)
        val >>= 8
    chunks.reverse()
    return bytes([0x80 | len(chunks)]) + bytes(chunks)


def _tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _encode_length(len(body)) + body


def _encode_int(val: int) -> bytes:
    if val == 0:
        return _tlv(0x02, b"\x00")
    neg = val < 0
    if neg:
        # Two's complement minimal bytes
        nbytes = (val.bit_length() + 8) // 8
        raw = val.to_bytes(nbytes, "big", signed=True)
    else:
        nbytes = (val.bit_length() + 8) // 8
        raw = val.to_bytes(nbytes, "big", signed=False)
        while len(raw) > 1 and raw[0] == 0 and not (raw[1] & 0x80):
            raw = raw[1:]
    return _tlv(0x02, raw)


def _encode_octet_string(s: Union[str, bytes]) -> bytes:
    raw = s.encode("utf-8") if isinstance(s, str) else s
    return _tlv(0x04, raw)


def _encode_oid(oid: str) -> bytes:
    parts = [int(x) for x in oid.strip(".").split(".") if x]
    if len(parts) < 2:
        raise ValueError(f"Invalid OID: {oid}")
    out = bytearray([parts[0] * 40 + parts[1]])
    for num in parts[2:]:
        if num == 0:
            out.append(0)
            continue
        enc = []
        v = num
        while v:
            enc.append(v & 0x7F)
            v >>= 7
        enc.reverse()
        for idx, b in enumerate(enc):
            out.append(b | (0x80 if idx < len(enc) - 1 else 0))
    return _tlv(0x06, bytes(out))


def _decode_length(buf: bytes, offset: int) -> Tuple[int, int]:
    first = buf[offset]
    offset += 1
    if first < 0x80:
        return first, offset
    nbytes = first & 0x7F
    if nbytes == 0 or offset + nbytes > len(buf):
        raise ValueError("Invalid BER length")
    val = int.from_bytes(buf[offset : offset + nbytes], "big")
    return val, offset + nbytes


def _decode_tlv(buf: bytes, offset: int) -> Tuple[int, bytes, int]:
    if offset >= len(buf):
        raise ValueError("Unexpected EOF in BER")
    tag = buf[offset]
    length, pos = _decode_length(buf, offset + 1)
    end = pos + length
    if end > len(buf):
        raise ValueError("Truncated BER element")
    return tag, buf[pos:end], end


def _decode_oid(raw: bytes) -> str:
    if not raw:
        return ""
    parts = [raw[0] // 40, raw[0] % 40]
    val = 0
    for b in raw[1:]:
        val = (val << 7) | (b & 0x7F)
        if not (b & 0x80):
            parts.append(val)
            val = 0
    return ".".join(str(p) for p in parts)


def _decode_value(tag: int, raw: bytes) -> SnmpValue:
    if tag == 0x02:  # INTEGER
        return int.from_bytes(raw, "big", signed=True) if raw else 0
    if tag in (0x41, 0x42, 0x43, 0x46):  # Counter32, Gauge32, TimeTicks, Counter64
        return int.from_bytes(raw, "big", signed=False) if raw else 0
    if tag == 0x04:  # OCTET STRING
        return raw
    if tag == 0x06:  # OID
        return _decode_oid(raw)
    if tag == 0x40 and len(raw) == 4:  # IpAddress
        return ".".join(str(b) for b in raw)
    if tag in (0x05, 0x80, 0x81, 0x82):  # NULL, noSuchObject, noSuchInstance, endOfMibView
        return None
    return raw


def _build_snmp_packet(pdu_tag: int, req_id: int, community: str, oids: Sequence[str]) -> bytes:
    varbinds = b"".join(_tlv(0x30, _encode_oid(oid) + b"\x05\x00") for oid in oids)
    pdu_body = _encode_int(req_id) + _encode_int(0) + _encode_int(0) + _tlv(0x30, varbinds)
    msg_body = _encode_int(1) + _encode_octet_string(community) + _tlv(pdu_tag, pdu_body)
    return _tlv(0x30, msg_body)


def _parse_snmp_response(data: bytes) -> Tuple[int, List[Tuple[str, SnmpValue]]]:
    tag, msg, _ = _decode_tlv(data, 0)
    if tag != 0x30:
        raise ValueError("Not an SNMP SEQUENCE")
    pos = 0
    _, _ver, pos = _decode_tlv(msg, pos)
    _, _comm, pos = _decode_tlv(msg, pos)
    pdu_tag, pdu, _ = _decode_tlv(msg, pos)
    if pdu_tag != 0xA2:  # GetResponse-PDU
        raise ValueError(f"Unexpected PDU tag: {pdu_tag:#x}")
    ppos = 0
    _, req_raw, ppos = _decode_tlv(pdu, ppos)
    req_id = int.from_bytes(req_raw, "big", signed=True)
    _, _err_status, ppos = _decode_tlv(pdu, ppos)
    _, _err_idx, ppos = _decode_tlv(pdu, ppos)
    _, vblist, _ = _decode_tlv(pdu, ppos)

    results: List[Tuple[str, SnmpValue]] = []
    vpos = 0
    while vpos < len(vblist):
        _, vb, vpos = _decode_tlv(vblist, vpos)
        bpos = 0
        _, oid_raw, bpos = _decode_tlv(vb, bpos)
        vtag, val_raw, _ = _decode_tlv(vb, bpos)
        results.append((_decode_oid(oid_raw), _decode_value(vtag, val_raw)))
    return req_id, results


def _as_text(val: SnmpValue) -> Optional[str]:
    if val is None:
        return None
    if isinstance(val, bytes):
        # Ignore raw binary garbage unless printable ASCII/UTF-8
        decoded = val.decode("utf-8", errors="ignore").strip().replace("\x00", "")
        cleaned = re.sub(r"[\r\n\t]+", " ", decoded)
        cleaned = re.sub(r"\s{2,}", " ", cleaned).strip()
        return cleaned or None
    return str(val).strip() or None


def _as_mac(val: SnmpValue) -> Optional[str]:
    if isinstance(val, bytes) and len(val) == 6:
        mac = ":".join(f"{b:02X}" for b in val)
        if mac not in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"):
            return mac
    return None


def snmp_get(
    ip: str, oids: Sequence[str], community: str = "public", timeout: float = 0.9
) -> Dict[str, SnmpValue]:
    """Send an SNMPv2c GET request for one or more OIDs."""
    req_id = random.randint(1000, 0x7FFFFFF)
    pkt = _build_snmp_packet(0xA0, req_id, community, oids)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(pkt, (ip, 161))
        data, _ = sock.recvfrom(65535)
        _rid, pairs = _parse_snmp_response(data)
        return {oid: val for oid, val in pairs}
    except Exception:
        return {}
    finally:
        sock.close()


def snmp_walk(
    ip: str,
    base_oid: str,
    community: str = "public",
    max_entries: int = 400,
    timeout: float = 0.9,
) -> List[Tuple[str, SnmpValue]]:
    """Perform a bounded SNMPv2c GETNEXT walk under base_oid."""
    prefix = base_oid.strip(".") + "."
    current = base_oid.strip(".")
    out: List[Tuple[str, SnmpValue]] = []
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        for _ in range(max_entries):
            req_id = random.randint(1000, 0x7FFFFFF)
            pkt = _build_snmp_packet(0xA1, req_id, community, [current])
            sock.sendto(pkt, (ip, 161))
            data, _ = sock.recvfrom(65535)
            _rid, pairs = _parse_snmp_response(data)
            if not pairs:
                break
            next_oid, val = pairs[0]
            if not next_oid or next_oid == current or not next_oid.startswith(prefix) or val is None:
                break
            out.append((next_oid, val))
            current = next_oid
    except Exception:
        pass
    finally:
        sock.close()
    return out


def _format_timeticks(ticks: SnmpValue) -> Optional[str]:
    if not isinstance(ticks, int) or ticks < 0:
        return None
    total_sec = ticks // 100
    days, rem = divmod(total_sec, 86400)
    hours, rem = divmod(rem, 3600)
    minutes = rem // 60
    return f"{days}d {hours}h {minutes}m"


def probe_snmp_device(
    ip: str, communities: Sequence[str] = ("public",), timeout: float = 0.85
) -> Dict[str, object]:
    """Read-only SNMPv2c probe for switches, routers, printers, and SNMP-enabled servers."""
    base_oids = [
        "1.3.6.1.2.1.1.1.0",  # sysDescr
        "1.3.6.1.2.1.1.5.0",  # sysName
        "1.3.6.1.2.1.1.3.0",  # sysUpTime
        "1.3.6.1.2.1.1.6.0",  # sysLocation
    ]
    res: Dict[str, SnmpValue] = {}
    used_comm: Optional[str] = None
    for comm in communities:
        c = comm.strip()
        if not c:
            continue
        got = snmp_get(ip, base_oids, community=c, timeout=timeout)
        if got.get("1.3.6.1.2.1.1.1.0") is not None or got.get("1.3.6.1.2.1.1.5.0") is not None:
            res = got
            used_comm = c
            break

    if not used_comm:
        return {}

    sys_descr = _as_text(res.get("1.3.6.1.2.1.1.1.0")) or ""
    sys_name = _as_text(res.get("1.3.6.1.2.1.1.5.0"))
    uptime = _format_timeticks(res.get("1.3.6.1.2.1.1.3.0"))
    sys_loc = _as_text(res.get("1.3.6.1.2.1.1.6.0"))

    # Query extended Entity MIB / Printer MIB / Cisco Serial OIDs
    ext_oids = [
        "1.3.6.1.2.1.47.1.1.1.1.11.1",   # entPhysicalSerialNum.1
        "1.3.6.1.2.1.47.1.1.1.1.13.1",   # entPhysicalModelName.1
        "1.3.6.1.2.1.43.5.1.1.17.1",     # prtGeneralSerialNumber.1
        "1.3.6.1.2.1.25.3.2.1.3.1",      # hrDeviceDescr.1 (Printer model)
        "1.3.6.1.2.1.43.10.2.1.4.1.1",   # prtMarkerLifeCount (Total pages)
        "1.3.6.1.2.1.43.11.1.1.8.1.1",   # prtMarkerSuppliesMaxCapacity
        "1.3.6.1.2.1.43.11.1.1.9.1.1",   # prtMarkerSuppliesLevel
        "1.3.6.1.4.1.9.3.6.3.0",         # Cisco chassisId serial
    ]
    ext = snmp_get(ip, ext_oids, community=used_comm, timeout=timeout)

    serial = (
        _as_text(ext.get("1.3.6.1.2.1.47.1.1.1.1.11.1"))
        or _as_text(ext.get("1.3.6.1.2.1.43.5.1.1.17.1"))
        or _as_text(ext.get("1.3.6.1.4.1.9.3.6.3.0"))
    )
    model = (
        _as_text(ext.get("1.3.6.1.2.1.47.1.1.1.1.13.1"))
        or _as_text(ext.get("1.3.6.1.2.1.25.3.2.1.3.1"))
    )

    page_count = ext.get("1.3.6.1.2.1.43.10.2.1.4.1.1")
    if not isinstance(page_count, int) or page_count < 0:
        page_count = None

    toner_pct = None
    max_cap = ext.get("1.3.6.1.2.1.43.11.1.1.8.1.1")
    cur_lvl = ext.get("1.3.6.1.2.1.43.11.1.1.9.1.1")
    if isinstance(max_cap, int) and isinstance(cur_lvl, int) and max_cap > 0 and cur_lvl >= 0:
        toner_pct = max(0, min(100, round((cur_lvl / max_cap) * 100)))

    dl = f"{sys_descr} {model or ''}".lower()
    manufacturer = None
    dev_type = None

    if any(k in dl for k in ("xerox", "laserjet", "officejet", "ricoh", "kyocera", "brother", "canon", "epson", "konica", "zebra", "printer", "workcentre")) or page_count is not None or toner_pct is not None:
        dev_type = "Printer"
        for kw, brand in [
            ("xerox", "Fuji Xerox"), ("workcentre", "Fuji Xerox"),
            ("hp ", "HP / HPE"), ("laserjet", "HP / HPE"), ("hewlett", "HP / HPE"),
            ("ricoh", "Ricoh"), ("kyocera", "Kyocera"), ("brother", "Brother"),
            ("canon", "Canon"), ("epson", "Seiko Epson"), ("konica", "Konica Minolta"),
            ("zebra", "Zebra"),
        ]:
            if kw in dl:
                manufacturer = brand
                break
    elif any(k in dl for k in ("cisco", "catalyst", "sg300", "sg350", "sg500", "cbs", "aruba", "procurve", "juniper", "junos", "switch", "comware")):
        dev_type = "Switch"
        if "cisco" in dl or "catalyst" in dl or "sg3" in dl or "cbs" in dl:
            manufacturer = "Cisco"
        elif "aruba" in dl or "procurve" in dl or "hp" in dl:
            manufacturer = "Aruba / HPE"
        elif "juniper" in dl or "junos" in dl:
            manufacturer = "Juniper Networks"
    elif any(k in dl for k in ("fortigate", "mikrotik", "routeros", "palo alto", "router", "firewall", "sophos")):
        dev_type = "Router"
        if "forti" in dl:
            manufacturer = "Fortinet"
        elif "mikrotik" in dl or "routeros" in dl:
            manufacturer = "MikroTik"
    elif any(k in dl for k in ("unifi", "ubiquiti", "aironet", "access point", "wap")):
        dev_type = "Access Point"
    elif any(k in dl for k in ("linux", "esxi", "vmware", "synology", "qnap", "windows server", "idrac", "ilo")):
        dev_type = "Server"

    if not model and sys_descr:
        m = re.search(r"\b((?:WS-)?C\d{3,4}[A-Z0-9-]*|SG\d{3}[A-Z0-9-]*|CBS\d{3}[A-Z0-9-]*|WorkCentre\s+\w+|LaserJet[^\r\n,;]+)", sys_descr, re.I)
        if m:
            model = m.group(1).strip()[:100]

    return {
        "hostname": sys_name,
        "os_firmware": sys_descr[:115] if sys_descr else None,
        "manufacturer": manufacturer,
        "model": model[:110] if model else None,
        "serial_number": serial[:110] if serial else None,
        "uptime": uptime,
        "department_location": sys_loc[:110] if sys_loc else None,
        "suggested_device_type": dev_type,
        "printer_toner_pct": toner_pct,
        "printer_page_count": page_count,
        "community": used_comm,
    }


def snmp_walk_arp_table(
    ip: str, communities: Sequence[str] = ("public",), timeout: float = 1.0
) -> Dict[str, str]:
    """Walk ipNetToMediaPhysAddress (1.3.6.1.2.1.4.22.1.2) on a router/switch to gather cross-VLAN IP->MAC mappings."""
    base = "1.3.6.1.2.1.4.22.1.2"
    for comm in communities:
        c = comm.strip()
        if not c:
            continue
        rows = snmp_walk(ip, base, community=c, max_entries=600, timeout=timeout)
        if rows:
            arp_map: Dict[str, str] = {}
            for oid, val in rows:
                parts = oid.split(".")
                if len(parts) >= 4:
                    ip_str = ".".join(parts[-4:])
                    mac = _as_mac(val)
                    if mac:
                        arp_map[ip_str] = mac
            if arp_map:
                return arp_map
    return {}


def _oid_tail_to_mac(oid: str) -> Optional[str]:
    """Convert the last 6 decimal sub-identifiers of an SNMP FDB OID to AA:BB:CC:DD:EE:FF."""
    parts = oid.split(".")
    if len(parts) < 6:
        return None
    try:
        octets = [int(p) for p in parts[-6:]]
        if any(o < 0 or o > 255 for o in octets):
            return None
        mac = ":".join(f"{o:02X}" for o in octets)
        if mac in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"):
            return None
        return mac
    except ValueError:
        return None


def snmp_walk_switch_ports(
    ip: str,
    communities: Sequence[str] = ("public",),
    timeout: float = 1.0,
    max_macs_per_access_port: int = 15,
) -> Tuple[Optional[str], Dict[str, str]]:
    """Walk BRIDGE-MIB / Q-BRIDGE-MIB on a switch to map MAC -> physical switch port name.

    Returns (switch_sysname, {MAC_UPPER: port_label}), filtering out uplink trunk ports
    that carry more than `max_macs_per_access_port` learned MAC addresses.
    """
    for comm in communities:
        c = comm.strip()
        if not c:
            continue

        # 1. Try standard BRIDGE-MIB dot1dTpFdbPort, then Q-BRIDGE-MIB dot1qTpFdbPort
        fdb_rows = snmp_walk(ip, "1.3.6.1.2.1.17.4.3.1.2", community=c, max_entries=800, timeout=timeout)
        if not fdb_rows:
            fdb_rows = snmp_walk(ip, "1.3.6.1.2.1.17.7.1.2.2.1.2", community=c, max_entries=800, timeout=timeout)
        if not fdb_rows:
            continue

        # 2. Fetch bridgePort -> ifIndex mapping
        bp_to_if: Dict[int, int] = {}
        for oid, val in snmp_walk(ip, "1.3.6.1.2.1.17.1.4.1.2", community=c, max_entries=300, timeout=timeout):
            try:
                bp = int(oid.split(".")[-1])
                if isinstance(val, int):
                    bp_to_if[bp] = val
            except ValueError:
                pass

        # 3. Fetch ifIndex -> port name (prefer compact ifName like Gi1/0/14, fallback ifDescr)
        if_names: Dict[int, str] = {}
        name_rows = snmp_walk(ip, "1.3.6.1.2.1.31.1.1.1.1", community=c, max_entries=400, timeout=timeout)
        if not name_rows:
            name_rows = snmp_walk(ip, "1.3.6.1.2.1.2.2.1.2", community=c, max_entries=400, timeout=timeout)
        for oid, val in name_rows:
            try:
                if_idx = int(oid.split(".")[-1])
                txt = _as_text(val)
                if txt:
                    if_names[if_idx] = txt
            except ValueError:
                pass

        # 4. Resolve switch sysName
        sys_res = snmp_get(ip, ["1.3.6.1.2.1.1.5.0"], community=c, timeout=timeout)
        sys_name = _as_text(sys_res.get("1.3.6.1.2.1.1.5.0")) if sys_res else None
        if sys_name and "." in sys_name:
            sys_name = sys_name.split(".")[0]

        # 5. Group MACs by resolved port name and skip obvious uplink/trunk ports
        port_macs: Dict[str, List[str]] = {}
        for oid, val in fdb_rows:
            if not isinstance(val, int) or val <= 0:
                continue
            mac = _oid_tail_to_mac(oid)
            if not mac:
                continue
            if_idx = bp_to_if.get(val, val)
            port_label = if_names.get(if_idx) or f"Port {val}"
            # Ignore CPU / VLAN SVI / Null virtual interfaces
            pl = port_label.lower()
            if pl.startswith(("vlan", "vl", "cpu", "null", "lo", "po", "port-channel", "trunk", "lag")):
                continue
            port_macs.setdefault(port_label, []).append(mac)

        mac_to_port: Dict[str, str] = {}
        for port_label, macs in port_macs.items():
            if len(macs) > max_macs_per_access_port:
                continue
            for m in macs:
                mac_to_port[m] = port_label

        if mac_to_port:
            return sys_name, mac_to_port

    return None, {}
