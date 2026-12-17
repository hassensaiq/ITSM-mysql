import asyncio
import ipaddress
import re
import socket
import subprocess
import sys
import time
from dataclasses import dataclass, field
from typing import Awaitable, Callable, Dict, List, Optional, Tuple

COMMON_PORTS = [21, 22, 23, 80, 135, 443, 445, 3389, 5985, 9100]
MAX_HOSTS_DISPLAY = 2048
MAX_HOSTS_SCAN = 1024

# Expanded offline IEEE OUI vendor prefix table (first 3 octets XX:XX:XX)
OUI_VENDORS: Dict[str, str] = {
    # Virtualization
    "00:0C:29": "VMware",
    "00:50:56": "VMware",
    "00:05:69": "VMware",
    "00:15:5D": "Microsoft Hyper-V",
    "08:00:27": "Oracle VirtualBox",
    "52:54:00": "QEMU / KVM",
    "00:1A:2B": "Ayecom / Lab NIC",
    "AA:BB:CC": "Cisco / Lab Switch",
    # Intel & Realtek
    "00:1B:21": "Intel",
    "00:1E:67": "Intel",
    "3C:FD:FE": "Intel",
    "A4:BF:01": "Intel",
    "00:E0:4C": "Realtek",
    # Dell (workstations, OptiPlex, PowerEdge)
    "00:14:22": "Dell",
    "00:1E:C9": "Dell",
    "08:92:04": "Dell",
    "10:98:19": "Dell",
    "14:18:77": "Dell",
    "14:FE:B5": "Dell",
    "18:66:DA": "Dell",
    "20:04:0F": "Dell",
    "24:6E:96": "Dell",
    "34:48:ED": "Dell",
    "44:A8:42": "Dell",
    "48:4D:7E": "Dell",
    "4C:D7:17": "Dell",
    "50:9A:4C": "Dell",
    "54:9F:35": "Dell",
    "54:BF:64": "Dell",
    "6C:3C:8C": "Dell",
    "70:B5:E8": "Dell",
    "74:86:E2": "Dell",
    "78:45:C4": "Dell",
    "8C:EC:4B": "Dell",
    "98:90:96": "Dell",
    "A4:1F:72": "Dell",
    "B0:83:FE": "Dell",
    "B8:2A:72": "Dell",
    "B8:CA:3A": "Dell",
    "C0:25:A5": "Dell",
    "C8:1F:66": "Dell",
    "CC:96:E5": "Dell",
    "D0:94:66": "Dell",
    "D4:AE:52": "Dell",
    "D8:9E:F3": "Dell",
    "DC:F4:01": "Dell",
    "E4:54:E8": "Dell",
    "E4:B9:7A": "Dell",
    "F4:8E:38": "Dell",
    "F8:B1:56": "Dell",
    "F8:BC:12": "Dell",
    # HP / HPE (ProLiant, EliteDesk, LaserJet)
    "00:17:A4": "HP / HPE",
    "00:21:5A": "HP / HPE",
    "10:60:4B": "HP / HPE",
    "3C:52:82": "HP / HPE",
    "3C:D9:2B": "HP / HPE",
    "6C:C2:17": "HP / HPE",
    "94:57:A5": "HP / HPE",
    "98:F2:B3": "HP / HPE",
    "9C:8E:99": "HP / HPE",
    "A0:D3:C1": "HP / HPE",
    "B4:E9:B8": "HP / HPE",
    "D4:C9:EF": "HP / HPE",
    "D8:9D:67": "HP / HPE",
    "E8:39:35": "HP / HPE",
    "EC:B1:D7": "HP / HPE",
    # Lenovo / IBM
    "00:09:6B": "Lenovo / IBM",
    "28:D2:44": "Lenovo",
    "48:2A:E3": "Lenovo",
    "54:E1:AD": "Lenovo",
    "70:5A:0F": "Lenovo",
    "98:FA:9B": "Lenovo",
    "C0:F8:7F": "Lenovo",
    "C8:5B:76": "Lenovo",
    "F0:DE:F1": "Lenovo",
    # Apple
    "00:03:93": "Apple",
    "3C:06:30": "Apple",
    "A4:83:E7": "Apple",
    "F0:18:98": "Apple",
    # Cisco (Catalyst, SG/CBS, IP Phones, Meraki)
    "00:00:0C": "Cisco",
    "00:19:06": "Cisco",
    "00:1B:D5": "Cisco",
    "00:23:04": "Cisco",
    "00:24:C4": "Cisco",
    "00:25:84": "Cisco",
    "00:26:0B": "Cisco",
    "0C:27:24": "Cisco",
    "1C:1D:86": "Cisco",
    "30:8B:B2": "Cisco",
    "34:DB:FD": "Cisco",
    "58:AC:78": "Cisco",
    "5C:A4:8A": "Cisco",
    "88:75:56": "Cisco",
    "AC:4A:67": "Cisco",
    "B0:FA:EB": "Cisco",
    "C4:71:FE": "Cisco",
    "D0:C7:89": "Cisco",
    "E8:BA:70": "Cisco",
    "F4:CF:E2": "Cisco",
    # Aruba / Ubiquiti / MikroTik / Fortinet / Juniper
    "00:0B:86": "Aruba / HPE",
    "20:4C:03": "Aruba / HPE",
    "9C:1C:12": "Aruba / HPE",
    "04:18:D6": "Ubiquiti",
    "18:E8:29": "Ubiquiti",
    "24:5A:4C": "Ubiquiti",
    "74:83:C2": "Ubiquiti",
    "FC:EC:DA": "Ubiquiti",
    "48:A9:8A": "MikroTik",
    "B8:69:F4": "MikroTik",
    "D4:CA:6D": "MikroTik",
    "00:09:0F": "Fortinet",
    "90:6C:AC": "Fortinet",
    "00:10:DB": "Juniper Networks",
    # PC Motherboards & Consumer Networking
    "D8:BB:C1": "Micro-Star (MSI)",
    "2C:F0:5D": "Micro-Star (MSI)",
    "40:8D:5C": "Giga-Byte",
    "B4:2E:99": "Giga-Byte",
    "18:31:BF": "ASUSTek",
    "00:1F:C6": "ASUSTek",
    "54:04:A6": "ASUSTek",
    "70:85:C2": "ASRock",
    "50:3E:AA": "TP-Link",
    "50:C7:BF": "TP-Link",
    "98:DA:C4": "TP-Link",
    "B0:BE:76": "TP-Link",
    "C0:25:E9": "TP-Link",
    "00:14:6C": "Netgear",
    "28:C6:8E": "Netgear",
    "A0:04:60": "Netgear",
    "00:25:90": "Supermicro",
    "AC:1F:6B": "Supermicro",
    # NAS & Appliances
    "00:11:32": "Synology",
    "24:5E:BE": "QNAP",
    "B8:27:EB": "Raspberry Pi",
    "DC:A6:32": "Raspberry Pi",
    "E4:5F:01": "Raspberry Pi",
    # Printers & Scanners
    "00:80:77": "Brother",
    "00:26:AB": "Seiko Epson",
    "00:1E:8F": "Canon",
    "08:00:37": "Fuji Xerox",
    "00:00:74": "Ricoh",
    "00:26:73": "Ricoh",
    "00:17:C8": "Kyocera",
    "00:C0:EE": "Kyocera",
    "00:20:6B": "Konica Minolta",
    "00:07:4D": "Zebra",
    "AC:3F:A4": "Zebra",
    "FC:4C:EA": "Zebra / Peripheral",
    # Cameras / Security / Industrial
    "50:3F:98": "Hikvision / IP Device",
    "C0:56:E3": "Hikvision",
    "44:19:B6": "Hikvision",
    "28:57:BE": "Hikvision",
    "BC:AD:28": "Hikvision",
    "E0:50:8B": "Dahua",
    "3C:EF:8C": "Dahua",
    "00:00:C0": "Western Digital / Network",
}


def lookup_oui_vendor(mac_address: Optional[str]) -> Optional[str]:
    """Resolve hardware vendor from MAC address OUI prefix."""
    if not mac_address:
        return None
    clean = _normalize_mac(mac_address)
    parts = clean.split(":")
    if len(parts) < 3:
        return None
    prefix = ":".join(parts[:3])
    return OUI_VENDORS.get(prefix)


@dataclass
class HostProbeResult:
    ip_address: str
    alive: bool
    latency_ms: Optional[float] = None
    mac_address: Optional[str] = None
    vendor: Optional[str] = None
    hostname: Optional[str] = None
    open_ports: List[int] = field(default_factory=list)


def calculate_subnet_info(subnet_cidr: str) -> dict:
    """Parse CIDR and return network metadata + usable host IP list."""
    net = ipaddress.ip_network(subnet_cidr.strip(), strict=False)
    hosts_iter = net.hosts()
    usable_ips: List[str] = []
    truncated = False
    for idx, ip in enumerate(hosts_iter):
        if idx >= MAX_HOSTS_DISPLAY:
            truncated = True
            break
        usable_ips.append(str(ip))

    total_usable = max(net.num_addresses - 2, 0) if net.prefixlen < 31 else net.num_addresses
    return {
        "network": str(net.network_address),
        "broadcast": str(net.broadcast_address),
        "netmask": str(net.netmask),
        "prefixlen": net.prefixlen,
        "total_usable": total_usable,
        "usable_ips": usable_ips,
        "truncated": truncated,
    }


async def _run_cmd_text(cmd: List[str], timeout: float) -> Tuple[int, str]:
    """Run a command asynchronously, falling back to executor if event loop lacks subprocess support."""
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        return proc.returncode or 0, stdout.decode(errors="ignore")
    except NotImplementedError:
        loop = asyncio.get_running_loop()

        def _blocking():
            res = subprocess.run(
                cmd,
                capture_output=True,
                timeout=timeout,
                check=False,
            )
            return res.returncode, res.stdout.decode(errors="ignore")

        return await loop.run_in_executor(None, _blocking)


async def ping_host(ip: str, timeout_ms: int = 700) -> Tuple[bool, Optional[float]]:
    """Run a single ICMP ping asynchronously across Windows and Linux."""
    is_win = sys.platform.startswith("win")
    if is_win:
        cmd = ["ping", "-n", "1", "-w", str(timeout_ms), ip]
    else:
        timeout_sec = max(1, round(timeout_ms / 1000))
        cmd = ["ping", "-c", "1", "-W", str(timeout_sec), ip]

    start = time.perf_counter()
    try:
        rc, text = await _run_cmd_text(cmd, timeout=(timeout_ms / 1000.0) + 1.5)
        elapsed_ms = round((time.perf_counter() - start) * 1000, 1)
        if rc == 0 and re.search(r"ttl=\d+", text, re.IGNORECASE):
            m = re.search(r"time[=<]\s*([\d.]+)\s*ms", text, re.IGNORECASE)
            if m:
                elapsed_ms = float(m.group(1))
            return True, elapsed_ms
        return False, None
    except (asyncio.TimeoutError, subprocess.TimeoutExpired, OSError):
        return False, None


async def check_tcp_port(ip: str, port: int, timeout: float = 0.6) -> bool:
    """Check if a TCP port is open."""
    try:
        conn = asyncio.open_connection(ip, port)
        _reader, writer = await asyncio.wait_for(conn, timeout=timeout)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return True
    except Exception:
        return False


async def check_ports(ip: str, ports: Optional[List[int]] = None, timeout: float = 0.6) -> List[int]:
    """Check multiple TCP ports concurrently and return open ones."""
    target_ports = ports or COMMON_PORTS
    results = await asyncio.gather(
        *(check_tcp_port(ip, p, timeout=timeout) for p in target_ports)
    )
    return [p for p, is_open in zip(target_ports, results) if is_open]


async def resolve_hostname(ip: str, timeout: float = 0.8) -> Optional[str]:
    """Attempt reverse DNS lookup without blocking the event loop."""
    loop = asyncio.get_running_loop()
    try:
        host, _, _ = await asyncio.wait_for(
            loop.run_in_executor(None, socket.gethostbyaddr, ip),
            timeout=timeout,
        )
        return host
    except Exception:
        return None


def _normalize_mac(mac: str) -> str:
    return mac.strip().replace("-", ":").upper()


async def get_arp_table() -> Dict[str, str]:
    """Read local ARP cache and return {ip_address: MAC_ADDRESS}."""
    arp_map: Dict[str, str] = {}
    commands = [["arp", "-a"]] if sys.platform.startswith("win") else [["ip", "neigh"], ["arp", "-n"]]

    for cmd in commands:
        try:
            _rc, output = await _run_cmd_text(cmd, timeout=3.0)
            for line in output.splitlines():
                ip_match = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", line)
                mac_match = re.search(
                    r"([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})", line
                )
                if ip_match and mac_match:
                    mac = _normalize_mac(mac_match.group(1))
                    if mac != "FF:FF:FF:FF:FF:FF":
                        arp_map[ip_match.group(1)] = mac
            if arp_map:
                break
        except Exception:
            continue
    return arp_map


async def probe_single_host(
    ip: str,
    ports: Optional[List[int]] = None,
    resolve_dns: bool = True,
) -> HostProbeResult:
    """Run live ICMP ping + TCP port checks + ARP/OUI/hostname lookup for one host."""
    ping_task = ping_host(ip, timeout_ms=900)
    ports_task = check_ports(ip, ports=ports or COMMON_PORTS, timeout=0.7)
    dns_task = resolve_hostname(ip) if resolve_dns else asyncio.sleep(0, result=None)

    (ping_ok, latency_ms), open_ports, hostname = await asyncio.gather(
        ping_task, ports_task, dns_task
    )
    arp_map = await get_arp_table()
    mac = arp_map.get(ip)
    alive = ping_ok or len(open_ports) > 0
    return HostProbeResult(
        ip_address=ip,
        alive=alive,
        latency_ms=latency_ms,
        mac_address=mac,
        vendor=lookup_oui_vendor(mac),
        hostname=hostname,
        open_ports=open_ports,
    )


async def scan_subnet(
    subnet_cidr: str,
    max_concurrency: int = 64,
    on_progress: Optional[Callable[[int, int, int], None]] = None,
    known_ips: Optional[List[str]] = None,
) -> Tuple[List[HostProbeResult], int]:
    """Two-phase IPS-safe subnet scan: ICMP discovery first, then polite TCP port checks on live/known hosts."""
    info = calculate_subnet_info(subnet_cidr)
    ips = info["usable_ips"][:MAX_HOSTS_SCAN]
    total = len(ips)
    known_set = set(known_ips or [])
    ping_sem = asyncio.Semaphore(min(max_concurrency, 48))
    completed = 0
    found = 0

    # Phase 1: ICMP sweep (avoids blasting thousands of TCP SYNs at unused IPs and tripping firewall/IPS rate limits)
    async def _ping_ip(ip: str) -> Optional[HostProbeResult]:
        nonlocal completed, found
        async with ping_sem:
            alive_icmp, latency = await ping_host(ip, timeout_ms=650)
            res: Optional[HostProbeResult] = None
            if alive_icmp:
                res = HostProbeResult(
                    ip_address=ip,
                    alive=True,
                    latency_ms=latency,
                    open_ports=[],
                )
                found += 1
            elif ip in known_set:
                # Re-check key TCP ports for previously known hosts that may block ICMP
                fallback_ports = await check_ports(ip, ports=[445, 3389, 80, 443, 22, 9100], timeout=0.65)
                if fallback_ports:
                    res = HostProbeResult(
                        ip_address=ip,
                        alive=True,
                        latency_ms=None,
                        open_ports=fallback_ports,
                    )
                    found += 1
            completed += 1
            if on_progress and (completed % 8 == 0 or completed == total):
                on_progress(completed, total, found)
            return res

    raw_results = await asyncio.gather(*(_ping_ip(ip) for ip in ips))
    live_hosts = [r for r in raw_results if r is not None]

    # Phase 2: Polite TCP port & reverse-DNS enrichment ONLY for confirmed live hosts
    if live_hosts:
        port_sem = asyncio.Semaphore(6)

        async def _enrich_live(host: HostProbeResult) -> None:
            async with port_sem:
                ports_task = check_ports(host.ip_address, ports=COMMON_PORTS, timeout=0.9)
                dns_task = resolve_hostname(host.ip_address, timeout=0.8)
                detected_ports, hostname = await asyncio.gather(ports_task, dns_task)
                if detected_ports:
                    host.open_ports = sorted(set(host.open_ports) | set(detected_ports))
                if hostname:
                    host.hostname = hostname

        await asyncio.gather(*(_enrich_live(h) for h in live_hosts))

    arp_map = await get_arp_table()
    for host in live_hosts:
        if host.ip_address in arp_map:
            host.mac_address = arp_map[host.ip_address]
            host.vendor = lookup_oui_vendor(host.mac_address)

    return live_hosts, total
