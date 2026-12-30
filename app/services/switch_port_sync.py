"""Strictly read-only SSH switch MAC address-table parser & device port mapper."""

import logging
import re
import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, List, Optional, Tuple

import paramiko
from sqlalchemy.orm import Session, joinedload

from app.database import SessionLocal
from app.inventory_collector import _connect_ssh_client
from app.models import Device, IpPhone, VLAN, utcnow
from app.security import resolve_credential_candidates

logger = logging.getLogger("nettrack.switch_ports")

# Match standard switch MAC formats: 001a.2b3c.4d5e, 00:1a:2b:3c:4d:5e, 00-1a-2b-3c-4d-5e, 001a2b-3c4d5e
MAC_TOKEN_RE = re.compile(
    r"\b(?:[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}"
    r"|(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}"
    r"|[0-9a-fA-F]{6}-[0-9a-fA-F]{6})\b"
)

# Physical / logical edge port names across Cisco IOS/SG/NX-OS and HP/Aruba
PORT_TOKEN_RE = re.compile(
    r"^(?:Gi(?:gabitEthernet)?|Fa(?:stEthernet)?|Te(?:nGigabitEthernet)?|Tw|Fo|"
    r"Eth(?:ernet)?|ge|fe|xe|et|e|g|xg)?\d+(?:[/:.]\d+){0,3}$|^[A-Za-z]?\d+$",
    re.I,
)

IGNORED_PORT_PREFIXES = (
    "cpu",
    "drop",
    "router",
    "switch",
    "internal",
    "sup",
    "vlan",
    "vl",
    "null",
    "lo",
    "po",
    "port-channel",
    "trk",
    "trunk",
    "lag",
    "veth",
)


def normalize_mac_key(mac: Optional[str]) -> Optional[str]:
    """Normalize any MAC string into uppercase 12-char hex without separators for reliable matching."""
    if not mac:
        return None
    hex_only = re.sub(r"[^0-9a-fA-F]", "", mac).upper()
    if len(hex_only) != 12:
        return None
    if hex_only in ("000000000000", "FFFFFFFFFFFF"):
        return None
    return hex_only


def _is_ignored_port(port: str) -> bool:
    pl = (port or "").strip().lower()
    if not pl or pl == "0":
        return True
    if any(pl.startswith(pref) for pref in IGNORED_PORT_PREFIXES):
        return True
    return False


def parse_switch_mac_table(output: str) -> List[Tuple[str, Optional[str], str]]:
    """Parse read-only `show mac address-table` / `show mac-address` text into (mac_hex12, vlan, port)."""
    entries: List[Tuple[str, Optional[str], str]] = []
    if not output:
        return entries

    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        m_mac = MAC_TOKEN_RE.search(line)
        if not m_mac:
            continue
        mac_key = normalize_mac_key(m_mac.group(0))
        if not mac_key:
            continue

        tokens = line.split()
        mac_tok_idx = -1
        for idx, tok in enumerate(tokens):
            if m_mac.group(0) in tok:
                mac_tok_idx = idx
                break
        if mac_tok_idx < 0:
            continue

        # Extract VLAN if present before MAC (Cisco IOS/SG/Nexus: VLAN column is numeric)
        vlan_val: Optional[str] = None
        for idx in range(mac_tok_idx):
            cand = tokens[idx].lstrip("*").strip()
            if cand.isdigit() and 1 <= int(cand) <= 4094:
                vlan_val = cand
                break

        # Extract port token: scan from the right after MAC first (Cisco IOS/Nexus/SG),
        # or trailing numeric VLAN after port (HP/Aruba ProCurve: `<mac>  <port>  <vlan>`)
        port_val: Optional[str] = None
        after_tokens = tokens[mac_tok_idx + 1 :]
        if any(t.lower() == "self" for t in after_tokens):
            continue
        if after_tokens:
            # HP ProCurve: `005056-ab1234   A14   10` or `005056-ab1234   1/1/14   10`
            if (
                vlan_val is None
                and len(after_tokens) >= 2
                and after_tokens[-1].isdigit()
                and 1 <= int(after_tokens[-1]) <= 4094
                and not after_tokens[0].isdigit()
            ):
                vlan_val = after_tokens[-1]
                cand_port = after_tokens[0].rstrip(",")
                if not _is_ignored_port(cand_port) and PORT_TOKEN_RE.match(cand_port):
                    port_val = cand_port

            if port_val is None:
                for tok in reversed(after_tokens):
                    clean_tok = tok.rstrip(",")
                    low_tok = clean_tok.lower()
                    if low_tok in ("dynamic", "static", "self", "learn", "learned", "yes", "no", "f", "t", "-", "*"):
                        continue
                    if _is_ignored_port(clean_tok):
                        # If the port is explicitly a trunk/Po/CPU, do not treat earlier tokens as port
                        port_val = None
                        break
                    if PORT_TOKEN_RE.match(clean_tok) and not (clean_tok.isdigit() and vlan_val == clean_tok):
                        port_val = clean_tok
                        break

        if port_val:
            entries.append((mac_key, vlan_val, port_val))

    return entries


def filter_edge_port_entries(
    entries: List[Tuple[str, Optional[str], str]],
    max_macs_per_port: int = 5,
) -> Dict[str, Tuple[Optional[str], str]]:
    """Return {mac_hex12: (vlan, port)} after skipping trunk/uplink ports exceeding threshold."""
    port_groups: Dict[str, List[Tuple[str, Optional[str]]]] = {}
    for mac_key, vlan_val, port_val in entries:
        bucket = port_groups.setdefault(port_val, [])
        if all(m != mac_key for m, _v in bucket):
            bucket.append((mac_key, vlan_val))

    mapped: Dict[str, Tuple[Optional[str], str]] = {}
    for port_val, items in port_groups.items():
        if len(items) > max_macs_per_port:
            continue
        for mac_key, vlan_val in items:
            mapped[mac_key] = (vlan_val, port_val)
    return mapped


def _run_read_only_mac_commands_shell(
    client: paramiko.SSHClient,
    shell_auth: Optional[Tuple[str, str]] = None,
) -> str:
    """Execute strictly read-only MAC table commands in an interactive switch shell."""
    chan = client.invoke_shell(width=220, height=60)
    chan.settimeout(2.5)
    chunks: List[str] = []
    try:
        time.sleep(0.45)
        init_buf = ""
        while chan.recv_ready():
            init_buf += chan.recv(4096).decode("utf-8", errors="replace")

        if shell_auth and ("user" in init_buf.lower() or "login" in init_buf.lower()):
            u, p = shell_auth
            chan.send(f"{u}\r")
            time.sleep(0.45)
            after_u = ""
            while chan.recv_ready():
                after_u += chan.recv(4096).decode("utf-8", errors="replace")
            if "pass" in after_u.lower():
                chan.send(f"{p}\r")
                time.sleep(0.9)
                after_p = ""
                while chan.recv_ready():
                    after_p += chan.recv(4096).decode("utf-8", errors="replace")
                if "user name:" in after_p.lower() or "authentication failed" in after_p.lower() or "invalid" in after_p.lower():
                    raise paramiko.AuthenticationException("Switch interactive login rejected credentials")
                if "change it now" in after_p.lower() or "(y/n)" in after_p.lower():
                    chan.send("N\r")
                    time.sleep(0.7)
                    while chan.recv_ready():
                        after_p += chan.recv(4096).decode("utf-8", errors="replace")
                chunks.append(after_p)
        else:
            chunks.append(init_buf)

        # Strictly read-only terminal paging disable first, then wait cleanly between commands
        chan.send("terminal datadump\r")
        time.sleep(0.35)
        while chan.recv_ready():
            chunks.append(chan.recv(4096).decode("utf-8", errors="replace"))

        is_sg_cbs = any("exceeded the maximum lifetime" in c.lower() or "datadump" in c.lower() for c in chunks)
        if not is_sg_cbs:
            chan.send("terminal length 0\rno page\r")
            time.sleep(0.35)
            while chan.recv_ready():
                chunks.append(chan.recv(4096).decode("utf-8", errors="replace"))

        def _send_and_drain(cmd_text: str, wait_sec: float = 5.5) -> str:
            chan.send(f"{cmd_text}\r")
            buf: List[str] = []
            cmd_deadline = time.monotonic() + wait_sec
            saw_mac = False
            idle = 0
            while time.monotonic() < cmd_deadline:
                if chan.recv_ready():
                    piece = chan.recv(8192).decode("utf-8", errors="replace")
                    buf.append(piece)
                    idle = 0
                    if MAC_TOKEN_RE.search(piece):
                        saw_mac = True
                    if "change it now" in piece.lower() or "(y/n)" in piece.lower():
                        chan.send("N\r")
                    elif "--More--" in piece or "More:" in piece:
                        chan.send(" ")
                    else:
                        lines = [ln.strip() for ln in piece.splitlines() if ln.strip()]
                        if lines and re.match(r"^[A-Za-z0-9_.-]{2,48}[#>]\s*$", lines[-1]):
                            break
                else:
                    idle += 1
                    # Give slow switches enough time to begin output before timing out idle
                    if (saw_mac and idle >= 5) or (not saw_mac and idle >= 10 and buf):
                        break
                    time.sleep(0.18)
            joined = "".join(buf)
            chunks.append(joined)
            return joined

        mac_out = _send_and_drain("show mac address-table", wait_sec=6.5)
        if not MAC_TOKEN_RE.search(mac_out):
            _send_and_drain("show mac-address", wait_sec=4.0)
        _send_and_drain("show power inline", wait_sec=2.5)
    finally:
        try:
            chan.close()
        except Exception:
            pass
    return "".join(chunks)


def parse_poe_status_table(output: str) -> Dict[str, str]:
    """Extract read-only {port: 'up'|'down'} from `show power inline` output when present."""
    poe_map: Dict[str, str] = {}
    if not output:
        return poe_map
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        toks = line.split()
        if len(toks) < 3:
            continue
        port = toks[0]
        if not PORT_TOKEN_RE.match(port) or _is_ignored_port(port):
            continue
        rest = " ".join(toks[1:]).lower()
        if " on " in f" {rest} " or "delivering" in rest or "powered-up" in rest:
            poe_map[port] = "up"
        elif " off " in f" {rest} " or "fault" in rest or "err-disable" in rest:
            poe_map[port] = "down"
    return poe_map


def _connect_sg_cbs_none_shell(ip: str, username: str, password: str, ssh_port: int = 22) -> Optional[paramiko.SSHClient]:
    """Fallback for Cisco Small Business (SG/CBS OpenSSH_*.RL) when auth_none + interactive shell prompt is required."""
    import socket as _socket

    for attempt in range(2):
        sock = None
        transport = None
        try:
            sock = _socket.create_connection((ip, ssh_port), timeout=6)
            transport = paramiko.Transport(sock)
            transport.banner_timeout = 8
            transport.auth_timeout = 8
            transport.start_client(timeout=8)
            banner = (transport.remote_version or "").lower()
            if ".rl" not in banner:
                transport.close()
                return None
            transport.auth_none(username)
            if transport.is_authenticated():
                cli = paramiko.SSHClient()
                cli.set_missing_host_key_policy(paramiko.AutoAddPolicy())
                cli._transport = transport
                cli._nettrack_shell_auth = (username, password)
                return cli
            transport.close()
        except Exception:
            if transport is not None:
                try:
                    transport.close()
                except Exception:
                    pass
            elif sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass
            if attempt == 0:
                time.sleep(1.0)
                continue
    return None


def _strip_telnet_iac(raw: bytes, sock: socket.socket) -> str:
    """Strip Telnet IAC negotiation bytes and refuse options cleanly (WONT/DONT)."""
    out = bytearray()
    i = 0
    n = len(raw)
    while i < n:
        b = raw[i]
        if b == 0xFF and i + 1 < n:
            cmd = raw[i + 1]
            if cmd in (0xFB, 0xFC, 0xFD, 0xFE) and i + 2 < n:  # WILL/WONT/DO/DONT
                opt = raw[i + 2]
                if cmd == 0xFD:  # DO -> WONT
                    try:
                        sock.sendall(bytes((0xFF, 0xFC, opt)))
                    except OSError:
                        pass
                elif cmd == 0xFB:  # WILL -> DONT
                    try:
                        sock.sendall(bytes((0xFF, 0xFE, opt)))
                    except OSError:
                        pass
                i += 3
                continue
            if cmd == 0xFA:  # SB ... IAC SE
                j = i + 2
                while j + 1 < n and not (raw[j] == 0xFF and raw[j + 1] == 0xF0):
                    j += 1
                i = j + 2
                continue
            i += 2
            continue
        out.append(b)
        i += 1
    return out.decode("utf-8", errors="replace")


def _telnet_read_until(sock: socket.socket, patterns: Tuple[str, ...], timeout: float = 5.0) -> str:
    deadline = time.time() + timeout
    buf = ""
    while time.time() < deadline:
        try:
            sock.settimeout(max(0.2, min(1.0, deadline - time.time())))
            chunk = sock.recv(8192)
            if not chunk:
                break
            buf += _strip_telnet_iac(chunk, sock)
            low = buf.lower()
            if any(p in low for p in patterns):
                break
        except socket.timeout:
            if buf:
                low = buf.lower()
                if any(p in low for p in patterns):
                    break
        except OSError:
            break
    return buf


def _fetch_switch_mac_table_telnet(
    ip: str,
    credentials: List[Tuple[str, str, str]],
    telnet_port: int = 23,
    timeout: float = 5.0,
) -> Tuple[bool, Optional[str], str]:
    """Strictly read-only Telnet fallback (port 23) when SSH port 22 is unreachable."""
    last_err = ""
    for username, password, _src in credentials:
        sock = None
        try:
            sock = socket.create_connection((ip, telnet_port), timeout=timeout)
            banner = _telnet_read_until(sock, ("username:", "user name:", "login:", "password:"), timeout=4.0)
            if not banner:
                last_err = f"Telnet port {telnet_port} returned empty banner."
                continue

            low = banner.lower()
            if "username:" in low or "user name:" in low or "login:" in low:
                sock.sendall((username + "\r\n").encode("utf-8", errors="ignore"))
                pw_prompt = _telnet_read_until(sock, ("password:",), timeout=4.0)
                if "password:" not in pw_prompt.lower():
                    last_err = "Telnet password prompt not received."
                    continue

            sock.sendall((password + "\r\n").encode("utf-8", errors="ignore"))
            after = _telnet_read_until(
                sock,
                (">", "#", "login invalid", "authentication failed", "bad password", "access denied"),
                timeout=4.5,
            )
            alow = after.lower()
            if any(err in alow for err in ("login invalid", "authentication failed", "bad password", "access denied")):
                last_err = "Telnet authentication failed."
                continue
            if ">" not in after and "#" not in after:
                last_err = "Telnet shell prompt not received."
                continue

            prompt_host: Optional[str] = None
            for line in reversed(after.splitlines()):
                m_prompt = re.match(r"^\s*([A-Za-z0-9_.-]{2,48})[#>]\s*$", line.strip())
                if m_prompt:
                    prompt_host = m_prompt.group(1)
                    break

            combined = ""
            # Strictly read-only commands only — never send configuration commands
            for cmd in ("terminal length 0", "show mac address-table", "show mac-address", "show power inline"):
                sock.sendall((cmd + "\r\n").encode("utf-8", errors="ignore"))
                out = ""
                deadline = time.time() + 5.0
                more_sent = 0
                while time.time() < deadline:
                    chunk = _telnet_read_until(sock, ("--more--", "more:", "\n"), timeout=1.0)
                    if not chunk:
                        break
                    out += chunk
                    if ("--more--" in chunk.lower() or "more:" in chunk.lower()) and more_sent < 12:
                        sock.sendall(b" ")
                        more_sent += 1
                        continue
                    stripped_tail = out.rstrip()
                    if stripped_tail.endswith("#") or stripped_tail.endswith(">"):
                        break
                combined += "\n" + out

            try:
                sock.sendall(b"exit\r\n")
            except OSError:
                pass
            if MAC_TOKEN_RE.search(combined):
                return True, prompt_host, combined
            last_err = "Telnet connected but no MAC entries returned."
        except OSError as exc:
            last_err = f"Telnet error: {exc}"
            break
        except Exception as exc:
            last_err = f"Telnet error: {exc}"
        finally:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass
    return False, None, last_err


def fetch_switch_mac_table_ssh(
    ip: str,
    credentials: List[Tuple[str, str, str]],
    ssh_port: int = 22,
) -> Tuple[bool, Optional[str], str]:
    """Connect to a switch over SSH and run read-only `show mac address-table` / `show mac-address`.

    Returns (ok, prompt_hostname, combined_output).
    """
    last_err = ""
    for username, password, _src in credentials:
        client = None
        try:
            try:
                client = _connect_ssh_client(ip, username, password, ssh_port=ssh_port)
            except paramiko.AuthenticationException as auth_exc:
                client = _connect_sg_cbs_none_shell(ip, username, password, ssh_port=ssh_port)
                if client is None:
                    raise auth_exc
            shell_auth = getattr(client, "_nettrack_shell_auth", None)
            combined = ""
            if not shell_auth:
                for cmd in ("show mac address-table", "show mac-address"):
                    try:
                        _stdin, stdout, _stderr = client.exec_command(cmd, timeout=8)
                        out = stdout.read().decode("utf-8", errors="replace")
                        if out and "--More--" not in out and "% Invalid" not in out and "Invalid input" not in out:
                            combined += "\n" + out
                            if MAC_TOKEN_RE.search(out):
                                break
                    except Exception:
                        pass
            if not MAC_TOKEN_RE.search(combined):
                combined = _run_read_only_mac_commands_shell(client, shell_auth=shell_auth)

            prompt_host: Optional[str] = None
            for line in reversed(combined.splitlines()):
                m_prompt = re.match(r"^\s*([A-Za-z0-9_.-]{2,48})[#>]\s*$", line.strip())
                if m_prompt:
                    prompt_host = m_prompt.group(1)
                    break
            return True, prompt_host, combined
        except Exception as exc:
            last_err = str(exc)
        finally:
            if client is not None:
                try:
                    client.close()
                except Exception:
                    pass

    ssh_unreachable = (
        "unable to connect to port" in last_err.lower()
        or "connection refused" in last_err.lower()
        or "timed out" in last_err.lower()
    )
    if ssh_unreachable and credentials:
        t_ok, t_host, t_out = _fetch_switch_mac_table_telnet(ip, credentials)
        if t_ok:
            return True, t_host, t_out
        if t_out:
            last_err = f"{last_err} | {t_out}"

    return False, None, last_err


def sync_switch_ports_db(
    db: Session,
    global_creds: List[Tuple[str, str, str]],
    max_macs_per_port: int = 5,
    fetcher=fetch_switch_mac_table_ssh,
) -> Dict[str, object]:
    """Scan all registered switches via read-only SSH and map edge MACs to physical switch ports."""
    switches = (
        db.query(Device)
        .options(joinedload(Device.vlan))
        .filter(Device.device_type == "Switch")
        .all()
    )
    all_devices = db.query(Device).all()
    all_phones = db.query(IpPhone).all()

    dev_by_mac: Dict[str, List[Device]] = {}
    for d in all_devices:
        mk = normalize_mac_key(d.mac_address)
        if mk:
            dev_by_mac.setdefault(mk, []).append(d)

    phone_by_mac: Dict[str, List[IpPhone]] = {}
    for p in all_phones:
        mk = normalize_mac_key(p.mac_address)
        if mk:
            phone_by_mac.setdefault(mk, []).append(p)

    now = utcnow()
    switches_scanned = 0
    matched_device_ids = set()
    matched_phone_ids = set()
    errors: List[str] = []

    tasks = []
    for sw in switches:
        creds = resolve_credential_candidates(device=sw, vlan=sw.vlan, global_creds=global_creds)
        creds_sorted = sorted(
            creds,
            key=lambda c: 0 if ("switch / linux ssh" in c[2].lower() or c[2] in ("Manual Override", "Device Saved")) else 1,
        )
        if not creds_sorted:
            continue
        tasks.append((sw, creds_sorted))

    def _scan_one(item):
        sw_obj, sw_creds = item
        ok, prompt_host, raw_out = fetcher(sw_obj.ip_address, sw_creds, ssh_port=sw_obj.ssh_port or 22)
        return sw_obj, ok, prompt_host, raw_out

    scan_results = []
    if tasks:
        workers = min(8, len(tasks))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futs = [pool.submit(_scan_one, item) for item in tasks]
            for fut in as_completed(futs):
                scan_results.append(fut.result())

    for sw, ok, prompt_host, raw_out in scan_results:
        if not ok:
            if raw_out:
                errors.append(f"{sw.hostname} ({sw.ip_address}): {raw_out[:120]}")
            continue

        switches_scanned += 1
        sw_label = (
            prompt_host
            if (prompt_host and (not sw.hostname or sw.hostname.startswith("HOST-")))
            else (sw.hostname or sw.ip_address)
        )
        raw_entries = parse_switch_mac_table(raw_out)
        edge_map = filter_edge_port_entries(raw_entries, max_macs_per_port=max_macs_per_port)
        poe_map = parse_poe_status_table(raw_out)

        for mac_key, (vlan_val, port_val) in edge_map.items():
            for dev in dev_by_mac.get(mac_key, []):
                if dev.id == sw.id:
                    continue
                dev.switch_name = sw_label[:128]
                dev.switch_port = port_val[:80]
                if vlan_val:
                    dev.switch_vlan = vlan_val[:32]
                dev.port_last_seen_at = now
                matched_device_ids.add(dev.id)

            for ph in phone_by_mac.get(mac_key, []):
                ph.switch_name = sw_label[:128]
                ph.switch_port = port_val[:64]
                if port_val in poe_map:
                    ph.poe_status = poe_map[port_val]
                if vlan_val and not ph.voice_vlan:
                    ph.voice_vlan = vlan_val[:32]
                matched_phone_ids.add(ph.id)

    db.commit()

    eligible_devices = [d for d in all_devices if d.device_type != "Switch"]
    unmatched_count = sum(1 for d in eligible_devices if d.id not in matched_device_ids)
    return {
        "switches_scanned": switches_scanned,
        "total_switches": len(switches),
        "devices_matched": len(matched_device_ids),
        "phones_matched": len(matched_phone_ids),
        "unmatched_count": unmatched_count,
        "errors": errors[:10],
    }


def run_sync_switch_ports_standalone(global_creds: List[Tuple[str, str, str]], max_macs_per_port: int = 5) -> Dict[str, object]:
    """Thread-safe wrapper opening its own SQLAlchemy session for FastAPI asyncio.to_thread."""
    db = SessionLocal()
    try:
        return sync_switch_ports_db(db, global_creds=global_creds, max_macs_per_port=max_macs_per_port)
    finally:
        db.close()
