import asyncio
import json
import logging
import os
import re
import socket
import ssl
import struct
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

import paramiko
import winrm

from app.scanner import (
    COMMON_PORTS,
    HostProbeResult,
    check_tcp_port,
    lookup_oui_vendor,
    probe_single_host,
)
from app.security_audit import audit_host_security_sync
from app.snmp_probe import probe_snmp_device

# Prevent Paramiko from flooding stderr with tracebacks on expected modern->legacy KEX fallbacks
logging.getLogger("paramiko.transport").setLevel(logging.CRITICAL)

WINRM_SPEC_PS = r"""
$ErrorActionPreference = 'SilentlyContinue'
$cs = Get-CimInstance Win32_ComputerSystem
$os = Get-CimInstance Win32_OperatingSystem
$cpus = @(Get-CimInstance Win32_Processor)
$bios = Get-CimInstance Win32_BIOS
$disks = @(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3")
$nics = @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "IPEnabled=True")

$macAddr = $null
foreach ($n in $nics) {
    if ($n.MACAddress) { $macAddr = $n.MACAddress.Trim().Replace('-', ':').ToUpper(); break }
}

$cpuName = ($cpus | Select-Object -First 1 -ExpandProperty Name)
if ($cpuName) { $cpuName = $cpuName.Trim() }
$cores = ($cpus | Measure-Object -Property NumberOfCores -Sum).Sum
$ramGb = if ($cs.TotalPhysicalMemory) { [math]::Round($cs.TotalPhysicalMemory / 1GB, 2) } else { $null }

$totalDiskBytes = ($disks | Measure-Object -Property Size -Sum).Sum
$freeDiskBytes = ($disks | Measure-Object -Property FreeSpace -Sum).Sum
$totalDiskGb = if ($totalDiskBytes) { [math]::Round($totalDiskBytes / 1GB, 2) } else { $null }
$freeDiskGb = if ($freeDiskBytes) { [math]::Round($freeDiskBytes / 1GB, 2) } else { $null }

$diskList = @()
foreach ($d in $disks) {
    if ($d.Size -gt 0) {
        $dTot = [math]::Round($d.Size / 1GB, 1)
        $dFree = [math]::Round($d.FreeSpace / 1GB, 1)
        $diskList += "$($d.DeviceID) $dFree/$dTot GB free"
    }
}

$uptimeStr = $null
if ($os.LastBootUpTime) {
    $span = (Get-Date) - $os.LastBootUpTime
    $uptimeStr = "{0}d {1}h {2}m" -f $span.Days, $span.Hours, $span.Minutes
}

$domainWg = if ($cs.PartOfDomain) { $cs.Domain } else { $cs.Workgroup }

$swList = @()
$seenSw = @{}
$regPaths = @(
    'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*',
    'HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
)
foreach ($rp in $regPaths) {
    foreach ($item in (Get-ItemProperty $rp -ErrorAction SilentlyContinue)) {
        if ($item.DisplayName -and -not $seenSw.ContainsKey($item.DisplayName)) {
            $seenSw[$item.DisplayName] = $true
            $swList += [ordered]@{
                name      = $item.DisplayName.Trim()
                version   = if ($item.DisplayVersion) { $item.DisplayVersion.Trim() } else { '' }
                publisher = if ($item.Publisher) { $item.Publisher.Trim() } else { '' }
            }
        }
    }
}
$swList = @($swList | Sort-Object { $_.name } | Select-Object -First 60)

$out = [ordered]@{
    hostname           = $cs.Name
    mac_address        = $macAddr
    domain_workgroup   = $domainWg
    os_firmware        = if ($os.Caption) { $os.Caption.Trim() } else { $null }
    os_build           = $os.BuildNumber
    manufacturer       = if ($cs.Manufacturer) { $cs.Manufacturer.Trim() } else { $null }
    model              = if ($cs.Model) { $cs.Model.Trim() } else { $null }
    serial_number      = if ($bios.SerialNumber) { $bios.SerialNumber.Trim() } else { $null }
    cpu_model          = $cpuName
    cpu_cores          = if ($cores) { [int]$cores } else { $null }
    ram_gb             = $ramGb
    storage_total_gb   = $totalDiskGb
    storage_free_gb    = $freeDiskGb
    disk_details       = ($diskList -join '; ')
    logged_in_user     = $cs.UserName
    uptime             = $uptimeStr
    installed_software = $swList
}
$out | ConvertTo-Json -Depth 4 -Compress
"""

WMI_DCOM_SPEC_PS = r"""
$ErrorActionPreference = 'Stop'
$target = $env:NETTRACK_WMI_HOST
$user = $env:NETTRACK_WMI_USER
$pass = $env:NETTRACK_WMI_PASS
$sec = ConvertTo-SecureString $pass -AsPlainText -Force
$cred = New-Object System.Management.Automation.PSCredential($user, $sec)
$opt = New-CimSessionOption -Protocol Dcom
$sess = New-CimSession -ComputerName $target -Credential $cred -SessionOption $opt -OperationTimeoutSec 12
try {
    $ErrorActionPreference = 'SilentlyContinue'
    $cs = Get-CimInstance -CimSession $sess -ClassName Win32_ComputerSystem -OperationTimeoutSec 10
    $os = Get-CimInstance -CimSession $sess -ClassName Win32_OperatingSystem -OperationTimeoutSec 10
    $cpus = @(Get-CimInstance -CimSession $sess -ClassName Win32_Processor -OperationTimeoutSec 10)
    $bios = Get-CimInstance -CimSession $sess -ClassName Win32_BIOS -OperationTimeoutSec 10
    $disks = @(Get-CimInstance -CimSession $sess -ClassName Win32_LogicalDisk -Filter "DriveType=3" -OperationTimeoutSec 10)
    $nics = @(Get-CimInstance -CimSession $sess -ClassName Win32_NetworkAdapterConfiguration -Filter "IPEnabled=True" -OperationTimeoutSec 10)

    if (-not $cs -and -not $os) {
        throw "WMI query returned no system data"
    }

    $macAddr = $null
    foreach ($n in $nics) {
        if ($n.IPAddress -and ($n.IPAddress -contains $target) -and $n.MACAddress) {
            $macAddr = $n.MACAddress.Trim().Replace('-', ':').ToUpper()
            break
        }
    }
    if (-not $macAddr) {
        foreach ($n in $nics) {
            if ($n.MACAddress) { $macAddr = $n.MACAddress.Trim().Replace('-', ':').ToUpper(); break }
        }
    }

    $cpuName = ($cpus | Select-Object -First 1 -ExpandProperty Name)
    if ($cpuName) { $cpuName = $cpuName.Trim() }
    $cores = ($cpus | Measure-Object -Property NumberOfCores -Sum).Sum
    $ramGb = if ($cs.TotalPhysicalMemory) { [math]::Round($cs.TotalPhysicalMemory / 1GB, 2) } else { $null }

    $totalDiskBytes = ($disks | Measure-Object -Property Size -Sum).Sum
    $freeDiskBytes = ($disks | Measure-Object -Property FreeSpace -Sum).Sum
    $totalDiskGb = if ($totalDiskBytes) { [math]::Round($totalDiskBytes / 1GB, 2) } else { $null }
    $freeDiskGb = if ($freeDiskBytes) { [math]::Round($freeDiskBytes / 1GB, 2) } else { $null }

    $diskList = @()
    foreach ($d in $disks) {
        if ($d.Size -gt 0) {
            $dTot = [math]::Round($d.Size / 1GB, 1)
            $dFree = [math]::Round($d.FreeSpace / 1GB, 1)
            $diskList += "$($d.DeviceID) $dFree/$dTot GB free"
        }
    }

    $uptimeStr = $null
    if ($os.LastBootUpTime) {
        $span = (Get-Date) - $os.LastBootUpTime
        $uptimeStr = "{0}d {1}h {2}m" -f $span.Days, $span.Hours, $span.Minutes
    }

    $domainWg = if ($cs.PartOfDomain) { $cs.Domain } else { $cs.Workgroup }

    $out = [ordered]@{
        hostname         = $cs.Name
        mac_address      = $macAddr
        domain_workgroup = $domainWg
        os_firmware      = if ($os.Caption) { $os.Caption.Trim() } else { $null }
        os_build         = $os.BuildNumber
        manufacturer     = if ($cs.Manufacturer) { $cs.Manufacturer.Trim() } else { $null }
        model            = if ($cs.Model) { $cs.Model.Trim() } else { $null }
        serial_number    = if ($bios.SerialNumber) { $bios.SerialNumber.Trim() } else { $null }
        cpu_model        = $cpuName
        cpu_cores        = if ($cores) { [int]$cores } else { $null }
        ram_gb           = $ramGb
        storage_total_gb = $totalDiskGb
        storage_free_gb  = $freeDiskGb
        disk_details     = ($diskList -join '; ')
        logged_in_user   = $cs.UserName
        uptime           = $uptimeStr
    }
    $out | ConvertTo-Json -Compress
} finally {
    if ($sess) { Remove-CimSession -CimSession $sess -ErrorAction SilentlyContinue }
}
"""

LINUX_SPEC_CMD = r"""sh -c '
echo "HOST=$(hostname 2>/dev/null)"
OS_NAME=""
if [ -f /etc/os-release ]; then
  OS_NAME=$(. /etc/os-release && echo "$PRETTY_NAME")
fi
if [ -z "$OS_NAME" ]; then
  OS_NAME=$(uname -sr 2>/dev/null)
fi
echo "OS=$OS_NAME"
echo "KERNEL=$(uname -r 2>/dev/null)"
CPU_MODEL=$(awk -F: "/model name/ {print \$2; exit}" /proc/cpuinfo 2>/dev/null | sed "s/^[ \t]*//")
if [ -z "$CPU_MODEL" ]; then
  CPU_MODEL=$(lscpu 2>/dev/null | awk -F: "/Model name/ {print \$2; exit}" | sed "s/^[ \t]*//")
fi
echo "CPU=$CPU_MODEL"
CORES=$(nproc 2>/dev/null || grep -c ^processor /proc/cpuinfo 2>/dev/null)
echo "CORES=$CORES"
RAM_BYTES=$(awk "/MemTotal/ {print \$2 * 1024}" /proc/meminfo 2>/dev/null)
echo "RAM_BYTES=$RAM_BYTES"
DISK_LINE=$(df -B1 -P --total 2>/dev/null | awk "/^total/ {print \$2\" \"\$4}")
if [ -z "$DISK_LINE" ]; then
  DISK_LINE=$(df -k -P / 2>/dev/null | awk "NR==2 {print \$2*1024\" \"\$4*1024}")
fi
echo "DISK_TOTAL_FREE=$DISK_LINE"
MFR=$(cat /sys/class/dmi/id/sys_vendor 2>/dev/null | tr -d "\n\r")
MOD=$(cat /sys/class/dmi/id/product_name 2>/dev/null | tr -d "\n\r")
SER=$(cat /sys/class/dmi/id/product_serial 2>/dev/null | tr -d "\n\r")
echo "MFR=$MFR"
echo "MOD=$MOD"
echo "SER=$SER"
USER_NOW=$(who 2>/dev/null | awk "NR==1 {print \$1}")
echo "USER=$USER_NOW"
UPTIME_STR=$(uptime -p 2>/dev/null || uptime 2>/dev/null | sed "s/.*up \([^,]*\),.*/\1/")
echo "UPTIME=$UPTIME_STR"
'"""


@dataclass
class CollectedSpecs:
    ip_address: str
    alive: bool
    method: str = "Unauthenticated"
    error: Optional[str] = None
    hostname: Optional[str] = None
    mac_address: Optional[str] = None
    vendor: Optional[str] = None
    open_ports: List[int] = field(default_factory=list)
    domain_workgroup: Optional[str] = None
    os_firmware: Optional[str] = None
    os_build: Optional[str] = None
    manufacturer: Optional[str] = None
    model: Optional[str] = None
    serial_number: Optional[str] = None
    cpu_model: Optional[str] = None
    cpu_cores: Optional[int] = None
    ram_gb: Optional[float] = None
    storage_total_gb: Optional[float] = None
    storage_free_gb: Optional[float] = None
    disk_details: Optional[str] = None
    logged_in_user: Optional[str] = None
    uptime: Optional[str] = None
    suggested_device_type: Optional[str] = None
    web_admin_url: Optional[str] = None
    department_location: Optional[str] = None
    installed_software: Optional[List[dict]] = None
    printer_toner_pct: Optional[int] = None
    printer_page_count: Optional[int] = None
    ssl_cert_expiry: Optional[str] = None
    ssl_cert_issuer: Optional[str] = None
    tls_version: Optional[str] = None
    security_risk: Optional[str] = None
    security_findings: Optional[List[str]] = None


# ---------------------------------------------------------------------------
# Password-Free Network Fingerprinting (SMB2 NTLMSSP, NetBIOS UDP 137, SSH/HTTP Banners)
# ---------------------------------------------------------------------------
_SERVER_NAME_RE = re.compile(
    r"(?:dc\d+|srv|serv|server|pacs|dbserver|sql|nphies|amsserv|laser-?fiche|esxi|proxmox|adfs|backup|(?:^|[-_])(?:dc|db|app|nas|mail|exch|file)(?:[-_\d.]|$))",
    re.I,
)


def _map_windows_build(major: int, minor: int, build: int, hostname: str = "") -> Tuple[str, str]:
    """Map Windows major.minor.build from SMB2 NTLMSSP into a readable OS name and device type."""
    is_srv_name = bool(hostname and _SERVER_NAME_RE.search(hostname))
    if major == 10 and minor == 0:
        if build >= 26100:
            if is_srv_name:
                return "Microsoft Windows Server 2025", "Server"
            return "Microsoft Windows 11 (24H2)", "PC"
        if build >= 22631:
            return "Microsoft Windows 11 (23H2)", "Server" if is_srv_name else "PC"
        if build >= 22621:
            return "Microsoft Windows 11 (22H2)", "Server" if is_srv_name else "PC"
        if build >= 22000:
            return "Microsoft Windows 11", "Server" if is_srv_name else "PC"
        if build == 20348:
            return "Microsoft Windows Server 2022", "Server"
        if build >= 19041:
            return "Microsoft Windows 10", "Server" if is_srv_name else "PC"
        if build == 17763:
            if is_srv_name:
                return "Microsoft Windows Server 2019", "Server"
            return "Microsoft Windows 10 / Server 2019", "PC"
        if build == 14393:
            if is_srv_name:
                return "Microsoft Windows Server 2016", "Server"
            return "Microsoft Windows 10 / Server 2016", "PC"
        return "Microsoft Windows 10/11", "Server" if is_srv_name else "PC"
    if major == 6 and minor == 3:
        return ("Microsoft Windows Server 2012 R2" if is_srv_name else "Microsoft Windows 8.1 / Server 2012 R2"), ("Server" if is_srv_name else "PC")
    if major == 6 and minor == 2:
        return ("Microsoft Windows Server 2012" if is_srv_name else "Microsoft Windows 8 / Server 2012"), ("Server" if is_srv_name else "PC")
    if major == 6 and minor == 1:
        return ("Microsoft Windows Server 2008 R2" if is_srv_name else "Microsoft Windows 7 / Server 2008 R2"), ("Server" if is_srv_name else "PC")
    if major == 6 and minor == 0:
        return "Microsoft Windows Vista / Server 2008", ("Server" if is_srv_name else "PC")
    return f"Microsoft Windows ({major}.{minor})", ("Server" if is_srv_name else "PC")


def _probe_smb_ntlm_sync(ip: str, timeout: float = 2.0) -> Dict[str, Optional[str]]:
    """Extract Windows OS build, DNS/NetBIOS hostname, and AD domain via password-free SMB2 NTLMSSP challenge."""
    def _nb(payload: bytes) -> bytes:
        return struct.pack(">I", len(payload)) + payload

    def _smb2_hdr(cmd: int, msg_id: int) -> bytes:
        return (
            b"\xfeSMB"
            + struct.pack("<H", 64)
            + struct.pack("<H", 0)
            + struct.pack("<I", 0)
            + struct.pack("<H", cmd)
            + struct.pack("<H", 1)
            + struct.pack("<I", 0)
            + struct.pack("<I", 0)
            + struct.pack("<Q", msg_id)
            + struct.pack("<I", 0)
            + struct.pack("<I", 0)
            + struct.pack("<Q", 0)
            + b"\x00" * 16
        )

    def _der(tag: int, content: bytes) -> bytes:
        ln = len(content)
        if ln < 0x80:
            return bytes([tag, ln]) + content
        lb = ln.to_bytes((ln.bit_length() + 7) // 8, "big")
        return bytes([tag, 0x80 | len(lb)]) + lb + content

    sock = None
    try:
        sock = socket.create_connection((ip, 445), timeout=timeout)
        sock.settimeout(timeout)
        dialects = [0x0202, 0x0210, 0x0300, 0x0302]
        neg = (
            struct.pack("<HHHHI", 36, len(dialects), 1, 0, 0)
            + uuid.uuid4().bytes
            + struct.pack("<Q", 0)
            + b"".join(struct.pack("<H", d) for d in dialects)
        )
        sock.sendall(_nb(_smb2_hdr(0, 0) + neg))
        _ = sock.recv(65535)

        ntlm_neg = (
            b"NTLMSSP\x00"
            + struct.pack("<I", 1)
            + struct.pack("<I", 0xE2088297)
            + b"\x00" * 16
            + b"\x06\x01\xb1\x1d\x00\x00\x00\x0f"
        )
        mech = b"\x06\x0a\x2b\x06\x01\x04\x01\x82\x37\x02\x02\x0a"
        spnego = _der(
            0x60,
            b"\x06\x06\x2b\x06\x01\x05\x05\x02"
            + _der(0xA0, _der(0x30, _der(0xA0, _der(0x30, mech)) + _der(0xA2, _der(0x04, ntlm_neg)))),
        )
        ss = struct.pack("<HBBIIHHQ", 25, 0, 1, 0, 0, 64 + 24, len(spnego), 0) + spnego
        sock.sendall(_nb(_smb2_hdr(1, 1) + ss))
        resp = sock.recv(65535)
    except Exception:
        return {}
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass

    idx = resp.find(b"NTLMSSP\x00\x02\x00\x00\x00")
    if idx < 0 or len(resp) < idx + 56:
        return {}
    m = resp[idx:]
    ti_len, _, ti_off = struct.unpack("<HHI", m[40:48])
    ver = m[48:56]
    major, minor, build = ver[0], ver[1], struct.unpack("<H", ver[2:4])[0]

    info: Dict[str, Optional[str]] = {}
    if ti_off + ti_len <= len(m):
        ti = m[ti_off : ti_off + ti_len]
        p = 0
        av_map = {1: "nb_computer", 2: "nb_domain", 3: "dns_computer", 4: "dns_domain"}
        while p + 4 <= len(ti):
            av_id, av_len = struct.unpack("<HH", ti[p : p + 4])
            p += 4
            if av_id == 0:
                break
            if p + av_len <= len(ti) and av_id in av_map:
                info[av_map[av_id]] = ti[p : p + av_len].decode("utf-16-le", "replace").strip()
            p += av_len

    host = info.get("dns_computer") or info.get("nb_computer")
    domain = info.get("dns_domain") or info.get("nb_domain")
    if domain and host and domain.lower() == host.lower():
        domain = "WORKGROUP"

    os_name, dev_type = _map_windows_build(major, minor, build, host or "")
    return {
        "hostname": host,
        "domain_workgroup": domain,
        "os_firmware": os_name,
        "os_build": str(build) if build else None,
        "suggested_device_type": dev_type,
    }


def _probe_nbns_sync(ip: str, timeout: float = 0.8) -> Dict[str, Optional[str]]:
    """Query NetBIOS Node Status (UDP 137) for MAC address, NetBIOS hostname, and workgroup/domain."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        hdr = struct.pack(">HHHHHH", 0x4E54, 0x0000, 1, 0, 0, 0)
        name = b"\x20" + b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" + b"\x00"
        sock.sendto(hdr + name + struct.pack(">HH", 0x0021, 0x0001), (ip, 137))
        data, _ = sock.recvfrom(4096)
    except Exception:
        return {}
    finally:
        sock.close()

    off = 12 + 34 + 4 + 4 + 2
    if len(data) <= off:
        return {}
    num = data[off]
    off += 1
    if len(data) < off + num * 18 + 6:
        return {}

    hostname = None
    domain = None
    for _ in range(num):
        nm = data[off : off + 15].decode("ascii", "replace").strip()
        suffix = data[off + 15]
        flags = struct.unpack(">H", data[off + 16 : off + 18])[0]
        is_group = bool(flags & 0x8000)
        if suffix == 0x00 and not is_group and not hostname and nm and not nm.startswith("__"):
            hostname = nm
        elif suffix == 0x00 and is_group and not domain and nm:
            domain = nm
        off += 18

    mac_bytes = data[off : off + 6]
    mac = ":".join(f"{b:02X}" for b in mac_bytes)
    if mac in ("00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"):
        mac = None
    return {
        "hostname": hostname,
        "domain_workgroup": domain,
        "mac_address": mac,
    }


def _probe_ssh_banner_sync(ip: str, ssh_port: int = 22, timeout: float = 1.2) -> Dict[str, Optional[str]]:
    """Read the unauthenticated SSH server banner to classify switches, routers, and Linux servers."""
    sock = None
    try:
        sock = socket.create_connection((ip, ssh_port), timeout=timeout)
        sock.settimeout(timeout)
        raw = sock.recv(256).decode("ascii", "replace").strip()
    except Exception:
        return {}
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass

    if not raw.startswith("SSH-"):
        return {}
    banner = raw.splitlines()[0].strip()
    bl = banner.lower()
    if "cisco" in bl:
        return {
            "manufacturer": "Cisco",
            "os_firmware": f"Cisco IOS ({banner})",
            "suggested_device_type": "Switch",
        }
    if bl.endswith(".rl") or "openssh_7.3p1.rl" in bl:
        return {
            "manufacturer": "Cisco",
            "model": "Small Business Switch (SG/CBS)",
            "os_firmware": f"Cisco SG/CBS ({banner})",
            "suggested_device_type": "Switch",
        }
    if "aruba" in bl or "procurve" in bl:
        return {
            "manufacturer": "Aruba / HPE",
            "os_firmware": f"ArubaOS ({banner})",
            "suggested_device_type": "Switch",
        }
    if "rosssh" in bl or "mikrotik" in bl:
        return {
            "manufacturer": "MikroTik",
            "os_firmware": f"RouterOS ({banner})",
            "suggested_device_type": "Router",
        }
    if "dropbear" in bl or "ubuntu" in bl or "debian" in bl or "openssh" in bl:
        return {
            "os_firmware": banner[:100],
            "suggested_device_type": "Server",
        }
    return {"os_firmware": banner[:100]}


def _probe_http_banner_sync(ip: str, open_ports: List[int], timeout: float = 1.5) -> Dict[str, Optional[str]]:
    """Grab HTTP/HTTPS Server header and <title> to identify printers, switches, iLO/iDRAC, and web appliances."""
    ports = [p for p in (80, 443) if p in open_ports]
    if not ports:
        return {}
    for port in ports:
        sock = None
        try:
            raw_sock = socket.create_connection((ip, port), timeout=timeout)
            raw_sock.settimeout(timeout)
            if port == 443:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                sock = ctx.wrap_socket(raw_sock, server_hostname=ip)
            else:
                sock = raw_sock
            req = f"GET / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: NetTrack\r\n\r\n".encode("ascii")
            sock.sendall(req)
            chunks = []
            total = 0
            while total < 8192:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            text = b"".join(chunks).decode("utf-8", "ignore")
        except Exception:
            continue
        finally:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass

        if not text:
            continue
        srv_m = re.search(r"^Server:\s*([^\r\n]+)", text, re.I | re.M)
        title_m = re.search(r"<title[^>]*>\s*([^<]{2,100})\s*</title>", text, re.I | re.S)
        srv = srv_m.group(1).strip() if srv_m else ""
        title = re.sub(r"\s+", " ", title_m.group(1)).strip() if title_m else ""
        comb = f"{srv} {title}".lower()
        scheme = "https" if port == 443 else "http"
        url = f"{scheme}://{ip}"

        # Printers
        printer_brands = [
            ("laserjet", "HP / HPE"),
            ("officejet", "HP / HPE"),
            ("hp ews", "HP / HPE"),
            ("ricoh", "Ricoh"),
            ("kyocera", "Kyocera"),
            ("brother", "Brother"),
            ("canon", "Canon"),
            ("epson", "Seiko Epson"),
            ("xerox", "Fuji Xerox"),
            ("konica", "Konica Minolta"),
            ("zebra", "Zebra"),
            ("printer", None),
        ]
        for kw, brand in printer_brands:
            if kw in comb:
                return {
                    "manufacturer": brand,
                    "model": title[:100] if title else (srv[:100] or None),
                    "os_firmware": title[:100] if title else (srv[:100] or "Network Printer"),
                    "suggested_device_type": "Printer",
                    "web_admin_url": url,
                }
        # Out-of-band server management / hypervisors
        if any(k in comb for k in ("idrac", "ilo", "esxi", "vmware", "proxmox", "synology", "qnap")):
            mfr = "Dell" if "idrac" in comb else "HP / HPE" if "ilo" in comb else "VMware" if ("esxi" in comb or "vmware" in comb) else None
            return {
                "manufacturer": mfr,
                "model": title[:100] if title else None,
                "os_firmware": (title or srv)[:100] or None,
                "suggested_device_type": "Server",
                "web_admin_url": url,
            }
        # Network gear / IP cameras
        if any(k in comb for k in ("cisco", "catalyst", "aruba", "fortigate", "mikrotik", "unifi", "ubiquiti", "tp-link", "netgear")):
            mfr = "Cisco" if ("cisco" in comb or "catalyst" in comb) else "Aruba / HPE" if "aruba" in comb else "Fortinet" if "forti" in comb else None
            return {
                "manufacturer": mfr,
                "model": title[:100] if title else None,
                "os_firmware": (title or srv)[:100] or None,
                "suggested_device_type": "Switch",
                "web_admin_url": url,
            }
        if any(k in comb for k in ("hikvision", "dahua", "ip camera", "nvr", "dvr", "axis", "app-webs")):
            mfr = "Hikvision" if ("hikvision" in comb or "app-webs" in comb) else "Dahua" if "dahua" in comb else None
            return {
                "manufacturer": mfr,
                "model": title[:100] if title else "IP Camera / NVR",
                "os_firmware": (title or srv)[:100] or None,
                "suggested_device_type": "Other",
                "web_admin_url": url,
            }
        if title and not any(k in comb for k in ("iis", "welcome", "apache", "nginx", "404", "403", "401", "error", "redirect")):
            return {"web_admin_url": url}
    return {}


def _fingerprint_unauth_sync(
    ip: str, open_ports: List[int], ssh_port: int = 22
) -> Dict[str, Optional[str]]:
    """Run fast password-free enrichment (SMB2 NTLMSSP, NetBIOS UDP 137, SSH banner, HTTP title)."""
    merged: Dict[str, Optional[str]] = {}
    method_tag = None

    if 445 in open_ports:
        smb = _probe_smb_ntlm_sync(ip, timeout=1.8)
        if smb:
            merged.update({k: v for k, v in smb.items() if v})
            method_tag = "SMB Fingerprint"

    if 135 in open_ports or 445 in open_ports or 3389 in open_ports or not open_ports:
        nb = _probe_nbns_sync(ip, timeout=0.7)
        if nb:
            if nb.get("mac_address"):
                merged.setdefault("mac_address", nb["mac_address"])
            if nb.get("hostname"):
                merged.setdefault("hostname", nb["hostname"])
            if nb.get("domain_workgroup"):
                merged.setdefault("domain_workgroup", nb["domain_workgroup"])
            if not method_tag:
                method_tag = "NetBIOS Probe"

    if 9100 in open_ports:
        merged["suggested_device_type"] = "Printer"
        if not method_tag:
            method_tag = "Banner Probe"

    if (22 in open_ports or ssh_port in open_ports) and not merged.get("os_firmware"):
        ssh_b = _probe_ssh_banner_sync(ip, ssh_port=ssh_port, timeout=1.2)
        if ssh_b:
            for k, v in ssh_b.items():
                if v:
                    merged.setdefault(k, v)
            if not method_tag:
                method_tag = "Banner Probe"

    if (80 in open_ports or 443 in open_ports) and (
        not merged.get("os_firmware") or merged.get("suggested_device_type") == "Printer" or 445 not in open_ports
    ):
        http_b = _probe_http_banner_sync(ip, open_ports, timeout=1.4)
        if http_b:
            for k, v in http_b.items():
                if v:
                    if k == "suggested_device_type" and merged.get(k) in ("PC", "Server"):
                        continue
                    merged.setdefault(k, v)
            if not method_tag and (http_b.get("model") or http_b.get("os_firmware") or http_b.get("manufacturer")):
                method_tag = "Banner Probe"

    if method_tag:
        merged["_method"] = method_tag
    return merged


def _winrm_endpoint(ip: str, port: int) -> str:
    scheme = "https" if port == 5986 else "http"
    return f"{scheme}://{ip}:{port}/wsman"


def _collect_winrm_sync(
    ip: str, username: str, password: str, winrm_port: int = 5985
) -> dict:
    endpoint = _winrm_endpoint(ip, winrm_port)
    last_exc: Optional[Exception] = None
    for transport in ("ntlm", "basic"):
        try:
            kwargs = {
                "auth": (username, password),
                "transport": transport,
                "read_timeout_sec": 15,
                "operation_timeout_sec": 10,
            }
            if winrm_port == 5986:
                kwargs["server_cert_validation"] = "ignore"
            session = winrm.Session(endpoint, **kwargs)
            res = session.run_ps(WINRM_SPEC_PS)
            if res.status_code == 0 and res.std_out:
                raw = res.std_out.decode("utf-8", errors="replace").strip()
                json_start = raw.find("{")
                if json_start != -1:
                    return json.loads(raw[json_start:])
                raise RuntimeError(f"Unexpected WinRM output: {raw[:160]}")
            err_msg = res.std_err.decode("utf-8", errors="replace").strip()
            raise RuntimeError(err_msg or f"WinRM exited with code {res.status_code}")
        except Exception as exc:
            last_exc = exc
            continue
    raise RuntimeError(str(last_exc) if last_exc else "WinRM connection failed")


def _collect_wmi_dcom_sync(
    ip: str, username: str, password: str, hostname_hint: Optional[str] = None
) -> dict:
    """Collect Windows hardware specs via WMI over DCOM (TCP 135) using PowerShell CIM."""
    if not sys.platform.startswith("win"):
        raise RuntimeError("WMI/DCOM fallback requires running NetTrack on Windows")

    candidate_users: List[str] = [username]
    if "\\" not in username and "@" not in username:
        candidate_users.append(f"{ip}\\{username}")
        if hostname_hint and "." in hostname_hint:
            domain_fqdn = hostname_hint.split(".", 1)[1].strip()
            if domain_fqdn:
                candidate_users.append(f"{username}@{domain_fqdn}")

    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    last_err = "WMI/DCOM connection failed"

    for cand_user in candidate_users:
        env = os.environ.copy()
        env["NETTRACK_WMI_HOST"] = ip
        env["NETTRACK_WMI_USER"] = cand_user
        env["NETTRACK_WMI_PASS"] = password
        try:
            res = subprocess.run(
                [
                    "powershell.exe",
                    "-NoProfile",
                    "-NonInteractive",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-Command",
                    WMI_DCOM_SPEC_PS,
                ],
                env=env,
                capture_output=True,
                text=True,
                timeout=22,
                creationflags=creation_flags,
                check=False,
            )
            stdout = (res.stdout or "").strip()
            stderr = (res.stderr or "").strip()
            if res.returncode == 0 and stdout:
                json_start = stdout.find("{")
                if json_start != -1:
                    return json.loads(stdout[json_start:])
            err_line = next((ln.strip() for ln in stderr.splitlines() if ln.strip()), "")
            last_err = err_line or f"WMI/DCOM exited with code {res.returncode}"
            # Only retry alternate username formats on auth/access errors
            if not any(k in last_err.lower() for k in ("access", "denied", "credential", "logon", "user", "password")):
                break
        except subprocess.TimeoutExpired:
            last_err = "WMI/DCOM timed out (RPC/DCOM firewall may block dynamic ports on target)"
            break
        except Exception as exc:
            last_err = str(exc)
            break

    raise RuntimeError(last_err)


def _run_winrm_command_sync(
    ip: str, username: str, password: str, command: str, winrm_port: int = 5985
) -> Tuple[bool, str, str]:
    endpoint = _winrm_endpoint(ip, winrm_port)
    last_exc: Optional[Exception] = None
    for transport in ("ntlm", "basic"):
        try:
            kwargs = {
                "auth": (username, password),
                "transport": transport,
                "read_timeout_sec": 20,
                "operation_timeout_sec": 15,
            }
            if winrm_port == 5986:
                kwargs["server_cert_validation"] = "ignore"
            session = winrm.Session(endpoint, **kwargs)
            res = session.run_ps(command)
            stdout = res.std_out.decode("utf-8", errors="replace")
            stderr = res.std_err.decode("utf-8", errors="replace")
            return res.status_code == 0, stdout, stderr
        except Exception as exc:
            last_exc = exc
            continue
    return False, "", str(last_exc) if last_exc else "WinRM connection failed"


LEGACY_SSH_KEX = [
    "diffie-hellman-group1-sha1",
    "diffie-hellman-group14-sha1",
    "diffie-hellman-group-exchange-sha1",
]
LEGACY_SSH_PUBKEYS = ["ssh-rsa", "ssh-dss"]


def _connect_ssh_client(
    ip: str, username: str, password: str, ssh_port: int = 22
) -> paramiko.SSHClient:
    """Connect via SSH using modern algorithms first, falling back to legacy Cisco/switch algorithms
    and keyboard-interactive auth only when required by the target device."""
    common_kwargs = {
        "hostname": ip,
        "port": ssh_port,
        "username": username,
        "password": password,
        "timeout": 6,
        "banner_timeout": 8,
        "auth_timeout": 8,
        "look_for_keys": False,
        "allow_agent": False,
    }

    def _connect_interactive(legacy: bool) -> paramiko.SSHClient:
        sock = None
        transport = None
        try:
            import socket as _socket

            sock = _socket.create_connection((ip, ssh_port), timeout=6)
            transport = paramiko.Transport(sock)
            if not legacy:
                transport.disabled_algorithms = {
                    "kex": LEGACY_SSH_KEX,
                    "pubkeys": LEGACY_SSH_PUBKEYS,
                }
            transport.banner_timeout = 8
            transport.auth_timeout = 8
            transport.start_client(timeout=8)

            def _kbd_handler(_title, _instructions, prompt_list):
                answers = []
                for prompt_text, _echo in prompt_list:
                    pl = (prompt_text or "").lower()
                    if "user" in pl or "login" in pl or "name" in pl:
                        answers.append(username)
                    else:
                        answers.append(password)
                return answers

            transport.auth_interactive(username, _kbd_handler)
            if not transport.is_authenticated():
                raise paramiko.AuthenticationException("Keyboard-interactive authentication failed")

            cli = paramiko.SSHClient()
            cli.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            cli._transport = transport
            return cli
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
            raise

    def _try_connect(legacy: bool) -> paramiko.SSHClient:
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        kwargs = dict(common_kwargs)
        if not legacy:
            kwargs["disabled_algorithms"] = {
                "kex": LEGACY_SSH_KEX,
                "pubkeys": LEGACY_SSH_PUBKEYS,
            }
        try:
            client.connect(**kwargs)
            return client
        except paramiko.BadAuthenticationType as exc:
            client.close()
            if "keyboard-interactive" in (exc.allowed_types or []):
                return _connect_interactive(legacy=legacy)
            # Cisco Small Business (SG/CBS, OpenSSH_*.RL) returns allowed_types=[''] and expects auth_none + shell login
            if not exc.allowed_types or exc.allowed_types == [""] or "none" in (exc.allowed_types or []):
                sock = None
                transport = None
                try:
                    import socket as _socket

                    sock = _socket.create_connection((ip, ssh_port), timeout=6)
                    transport = paramiko.Transport(sock)
                    if not legacy:
                        transport.disabled_algorithms = {
                            "kex": LEGACY_SSH_KEX,
                            "pubkeys": LEGACY_SSH_PUBKEYS,
                        }
                    transport.banner_timeout = 8
                    transport.auth_timeout = 8
                    transport.start_client(timeout=8)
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
            raise
        except Exception:
            client.close()
            raise

    try:
        return _try_connect(legacy=False)
    except paramiko.AuthenticationException:
        raise
    except paramiko.SSHException as exc:
        err_l = str(exc).lower()
        if not any(
            k in err_l
            for k in (
                "incompatible",
                "kex",
                "key",
                "cipher",
                "mac",
                "algorithm",
                "negotiation",
                "no acceptable",
            )
        ):
            raise

    # Legacy fallback for older switches (e.g., Cisco IOS diffie-hellman-group1-sha1 + ssh-rsa)
    return _try_connect(legacy=True)


def _parse_network_show_version(ver_out: str, remote_banner: str = "") -> dict:
    """Parse read-only 'show version' output from Cisco IOS / IOS-XE / Aruba / HP / Juniper switches."""
    lines = [ln.strip() for ln in ver_out.splitlines() if ln.strip()]
    first_line = next(
        (
            ln
            for ln in lines
            if any(
                k in ln.lower()
                for k in ("cisco", "ios", "aruba", "procurve", "junos", "comware", "routeros", "version", "software")
            )
        ),
        lines[0] if lines else "Network OS",
    )

    serial_match = re.search(
        r"(?:System\s+serial\s+number|Processor\s+board\s+ID|Serial(?:\s+Number)?|S/N)\s*[:#]\s*([A-Z0-9-]+)",
        ver_out,
        re.I,
    )
    model_match = re.search(
        r"(?:Model\s+number|Model|Hardware)\s*[:]\s*([^\r\n,]+)", ver_out, re.I
    )
    if not model_match:
        model_match = re.search(
            r"cisco\s+((?:WS-)?[A-Z0-9][A-Z0-9./-]{2,})\s+\(", ver_out, re.I
        )

    host_uptime = re.search(r"^([^\s#>]+)\s+uptime\s+is\s+([^\r\n]+)", ver_out, re.I | re.M)
    hostname = host_uptime.group(1).strip() if host_uptime else None
    uptime = host_uptime.group(2).strip()[:110] if host_uptime else None

    combined = f"{remote_banner} {ver_out}".lower()
    manufacturer = None
    if "cisco" in combined:
        manufacturer = "Cisco"
    elif "aruba" in combined:
        manufacturer = "Aruba"
    elif "procurve" in combined or "hewlett-packard" in combined or "hpe" in combined:
        manufacturer = "HP / HPE"
    elif "juniper" in combined or "junos" in combined:
        manufacturer = "Juniper Networks"
    elif "mikrotik" in combined or "routeros" in combined:
        manufacturer = "MikroTik"

    return {
        "hostname": hostname,
        "os_firmware": first_line[:110] if first_line else "Network OS",
        "manufacturer": manufacturer,
        "model": model_match.group(1).strip()[:110] if model_match else None,
        "serial_number": serial_match.group(1).strip()[:110] if serial_match else None,
        "uptime": uptime,
        "suggested_device_type": "Switch",
    }


def _collect_network_cli_via_shell(
    client: paramiko.SSHClient,
    shell_auth: Optional[Tuple[str, str]] = None,
) -> str:
    """Read-only 'terminal length 0' / 'terminal datadump' + 'show version' via interactive shell for legacy IOS & Cisco SG/CBS."""
    chan = client.invoke_shell(width=200, height=50)
    chan.settimeout(2.5)
    chunks: List[str] = []
    try:
        time.sleep(0.5)
        init_buf = ""
        while chan.recv_ready():
            init_buf += chan.recv(4096).decode("utf-8", errors="replace")

        if shell_auth and ("user" in init_buf.lower() or "login" in init_buf.lower()):
            u, p = shell_auth
            chan.send(f"{u}\r")
            time.sleep(0.5)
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
                chunks.append(after_p)
        else:
            chunks.append(init_buf)

        # Support both Cisco IOS (terminal length 0) and Cisco SG/CBS (terminal datadump)
        chan.send("terminal datadump\rterminal length 0\rshow version\r")
        deadline = time.monotonic() + 5.0
        idle_ticks = 0
        while time.monotonic() < deadline:
            if chan.recv_ready():
                data = chan.recv(4096).decode("utf-8", errors="replace")
                chunks.append(data)
                idle_ticks = 0
                if "--More--" in data or "More:" in data:
                    chan.send(" ")
            else:
                idle_ticks += 1
                if idle_ticks >= 6 and chunks:
                    break
                time.sleep(0.15)
    finally:
        try:
            chan.close()
        except Exception:
            pass
    return "".join(chunks)


def _collect_ssh_sync(
    ip: str, username: str, password: str, ssh_port: int = 22
) -> dict:
    client = _connect_ssh_client(ip, username, password, ssh_port)
    try:
        transport = client.get_transport()
        remote_banner = (transport.remote_version or "") if transport else ""
        shell_auth = getattr(client, "_nettrack_shell_auth", None)
        is_network_appliance = bool(shell_auth) or any(
            k in remote_banner.lower()
            for k in ("cisco", "aruba", "procurve", "huawei", "junos", "mikrotik", "forti", ".rl")
        )

        if not is_network_appliance:
            try:
                _stdin, stdout, _stderr = client.exec_command(LINUX_SPEC_CMD, timeout=10)
                out = stdout.read().decode("utf-8", errors="replace")
                kv = {}
                for line in out.splitlines():
                    if "=" in line:
                        k, v = line.split("=", 1)
                        kv[k.strip()] = v.strip()

                if kv.get("HOST") or kv.get("OS"):
                    ram_gb = None
                    if kv.get("RAM_BYTES", "").isdigit():
                        ram_gb = round(int(kv["RAM_BYTES"]) / (1024 ** 3), 2)

                    total_gb = None
                    free_gb = None
                    disk_parts = kv.get("DISK_TOTAL_FREE", "").split()
                    if len(disk_parts) == 2 and disk_parts[0].isdigit() and disk_parts[1].isdigit():
                        total_gb = round(int(disk_parts[0]) / (1024 ** 3), 2)
                        free_gb = round(int(disk_parts[1]) / (1024 ** 3), 2)

                    cores = int(kv["CORES"]) if kv.get("CORES", "").isdigit() else None
                    return {
                        "hostname": kv.get("HOST") or None,
                        "os_firmware": kv.get("OS") or None,
                        "os_build": kv.get("KERNEL") or None,
                        "cpu_model": kv.get("CPU") or None,
                        "cpu_cores": cores,
                        "ram_gb": ram_gb,
                        "storage_total_gb": total_gb,
                        "storage_free_gb": free_gb,
                        "manufacturer": kv.get("MFR") or None,
                        "model": kv.get("MOD") or None,
                        "serial_number": kv.get("SER") or None,
                        "logged_in_user": kv.get("USER") or None,
                        "uptime": kv.get("UPTIME") or None,
                    }
            except Exception:
                pass

        # Network switch / appliance read-only 'show version' probe
        ver_out = ""
        if shell_auth:
            ver_out = _collect_network_cli_via_shell(client, shell_auth=shell_auth).strip()
        else:
            try:
                _stdin, stdout, _stderr = client.exec_command("show version", timeout=6)
                ver_out = stdout.read().decode("utf-8", errors="replace").strip()
            except Exception:
                ver_out = ""

            if not ver_out or len(ver_out) < 40 or "--More--" in ver_out:
                try:
                    shell_out = _collect_network_cli_via_shell(client)
                    if len(shell_out.strip()) > len(ver_out):
                        ver_out = shell_out.strip()
                except Exception:
                    pass

        if ver_out:
            return _parse_network_show_version(ver_out, remote_banner=remote_banner)

        return {}
    finally:
        client.close()


def _run_ssh_command_sync(
    ip: str, username: str, password: str, command: str, ssh_port: int = 22
) -> Tuple[bool, str, str]:
    client = None
    try:
        client = _connect_ssh_client(ip, username, password, ssh_port)
        _stdin, stdout, stderr = client.exec_command(command, timeout=15)
        rc = stdout.channel.recv_exit_status()
        out = stdout.read().decode("utf-8", errors="replace")
        err = stderr.read().decode("utf-8", errors="replace")
        return rc == 0, out, err
    except Exception as exc:
        return False, "", str(exc)
    finally:
        if client is not None:
            client.close()


def parse_open_ports_csv(ports_csv: Optional[str]) -> List[int]:
    """Parse a comma-separated open_ports string into sorted unique integer port numbers."""
    if not ports_csv:
        return []
    out: List[int] = []
    for tok in str(ports_csv).split(","):
        s = tok.strip()
        if s.isdigit():
            p = int(s)
            if 1 <= p <= 65535 and p not in out:
                out.append(p)
    return sorted(out)


def infer_device_type_from_signals(
    open_ports: List[int],
    hostname: Optional[str] = None,
    vendor: Optional[str] = None,
    domain_workgroup: Optional[str] = None,
    scan_method: Optional[str] = None,
) -> Optional[str]:
    """Classify PC / Server / Printer / Switch from open ports, NetBIOS, AD domain, and OUI vendor."""
    ports = set(open_ports or [])
    vl = (vendor or "").lower()
    hl = (hostname or "").strip()

    if 9100 in ports or any(
        k in vl for k in ("xerox", "ricoh", "kyocera", "brother", "canon", "epson", "konica", "zebra")
    ):
        return "Printer"

    if any(k in vl for k in ("cisco", "aruba", "juniper", "mikrotik", "fortinet", "ubiquiti")):
        if ports & {22, 23, 80, 443} or not (ports & {135, 445, 3389, 5985}):
            return "Switch"

    has_windows_ports = bool(ports & {135, 445, 3389, 5985})
    has_windows_identity = bool(domain_workgroup) or (scan_method == "NetBIOS Probe")
    if has_windows_ports or has_windows_identity:
        if hl and _SERVER_NAME_RE.search(hl):
            return "Server"
        return "PC"

    if 22 in ports and 23 in ports:
        return "Switch"

    return None


async def collect_device_specs(
    ip: str,
    device_type: str = "PC",
    username: Optional[str] = None,
    password: Optional[str] = None,
    ssh_port: int = 22,
    winrm_port: int = 5985,
    probe: Optional[HostProbeResult] = None,
    credentials: Optional[List[Tuple[str, str, str]]] = None,
    snmp_communities: Tuple[str, ...] = ("public",),
    known_open_ports: Optional[List[int]] = None,
) -> CollectedSpecs:
    """Collect hardware & OS specifications using WinRM, WMI/DCOM, SSH, SNMP, or password-free fingerprinting."""
    if probe is None:
        ports_to_check = sorted(set(COMMON_PORTS) | {ssh_port, winrm_port})
        probe = await probe_single_host(ip, ports=ports_to_check, resolve_dns=True)

    # If fast subnet probe found the host alive via ICMP but missed TCP ports on a routed VLAN,
    # re-verify known/key Windows & network ports with a relaxed timeout before fingerprinting.
    effective_ports = list(probe.open_ports)
    if probe.alive and not effective_ports:
        candidate_ports = sorted(
            set(known_open_ports or []) | {135, 445, 3389, winrm_port, ssh_port, 80, 443, 9100}
        )
        rechecked = await asyncio.gather(
            *(check_tcp_port(ip, p, timeout=1.2) for p in candidate_ports)
        )
        effective_ports = [p for p, ok_p in zip(candidate_ports, rechecked) if ok_p]
    elif probe.alive and 445 not in effective_ports and (
        135 in effective_ports
        or 3389 in effective_ports
        or (known_open_ports and 445 in known_open_ports)
    ):
        if await check_tcp_port(ip, 445, timeout=1.2):
            effective_ports = sorted(set(effective_ports) | {445})

    fallback_hint_ports = sorted(set(effective_ports) | set(known_open_ports or []))

    specs = CollectedSpecs(
        ip_address=ip,
        alive=probe.alive,
        method="Unauthenticated",
        hostname=probe.hostname,
        mac_address=probe.mac_address,
        vendor=probe.vendor or lookup_oui_vendor(probe.mac_address),
        open_ports=effective_ports,
    )

    cred_list: List[Tuple[str, str, str]] = []
    seen_creds = set()
    if credentials:
        for u, p, src in credentials:
            if u and p and (u.lower(), p) not in seen_creds:
                seen_creds.add((u.lower(), p))
                cred_list.append((u, p, src))
    if username and password and (username.lower(), password) not in seen_creds:
        seen_creds.add((username.lower(), password))
        cred_list.insert(0, (username, password, "Direct"))

    if not probe.alive and not cred_list:
        specs.error = "Host unreachable on ICMP and common ports"
        return specs

    # Always run fast password-free fingerprinting (SMB2 NTLMSSP, NetBIOS, SSH/HTTP banners)
    # so OS Version, AD Domain, Hostname, MAC/Vendor, and Device Type populate even without admin passwords.
    fp_method: Optional[str] = None
    if probe.alive:
        fp = await asyncio.to_thread(_fingerprint_unauth_sync, ip, effective_ports, ssh_port)
        if fp:
            if fp.get("hostname") and (
                not specs.hostname
                or specs.hostname == ip
                or specs.hostname.startswith("HOST-")
            ):
                specs.hostname = fp["hostname"]
            if fp.get("mac_address") and not specs.mac_address:
                specs.mac_address = fp["mac_address"]
                specs.vendor = specs.vendor or lookup_oui_vendor(specs.mac_address)
            if fp.get("domain_workgroup"):
                specs.domain_workgroup = fp["domain_workgroup"]
            if fp.get("os_firmware"):
                specs.os_firmware = fp["os_firmware"]
            if fp.get("os_build"):
                specs.os_build = fp["os_build"]
            if fp.get("manufacturer"):
                specs.manufacturer = fp["manufacturer"]
                specs.vendor = specs.vendor or fp["manufacturer"]
            if fp.get("model"):
                specs.model = fp["model"]
            if fp.get("suggested_device_type"):
                specs.suggested_device_type = fp["suggested_device_type"]
            if fp.get("web_admin_url"):
                specs.web_admin_url = fp["web_admin_url"]
            fp_method = fp.get("_method")
            if fp_method:
                specs.method = fp_method

    # Infer device type from Windows ports (135/445/3389/5985), NetBIOS/AD domain, or OUI vendor
    if not specs.suggested_device_type:
        specs.suggested_device_type = infer_device_type_from_signals(
            open_ports=fallback_hint_ports,
            hostname=specs.hostname,
            vendor=specs.vendor or specs.manufacturer,
            domain_workgroup=specs.domain_workgroup,
            scan_method=fp_method,
        )

    # Read-only SNMPv2c probe for Printers, Switches, Routers, APs, or non-SMB hosts
    eff_hint = specs.suggested_device_type or device_type
    should_try_snmp = probe.alive and bool(snmp_communities) and (
        eff_hint in ("Printer", "Switch", "Router", "Access Point")
        or 9100 in effective_ports
        or (445 not in effective_ports and 3389 not in effective_ports)
    )
    snmp_ok = False
    if should_try_snmp:
        snmp_data = await asyncio.to_thread(probe_snmp_device, ip, snmp_communities, 0.85)
        if snmp_data:
            snmp_ok = True
            specs.method = "SNMP"
            if snmp_data.get("hostname") and (
                not specs.hostname or specs.hostname == ip or specs.hostname.startswith("HOST-") or specs.hostname.startswith("XC-")
            ):
                specs.hostname = str(snmp_data["hostname"])
            if snmp_data.get("os_firmware"):
                specs.os_firmware = str(snmp_data["os_firmware"])
            if snmp_data.get("manufacturer"):
                specs.manufacturer = str(snmp_data["manufacturer"])
                specs.vendor = specs.vendor or str(snmp_data["manufacturer"])
            if snmp_data.get("model"):
                specs.model = str(snmp_data["model"])
            if snmp_data.get("serial_number"):
                specs.serial_number = str(snmp_data["serial_number"])
            if snmp_data.get("uptime"):
                specs.uptime = str(snmp_data["uptime"])
            if snmp_data.get("department_location"):
                specs.department_location = str(snmp_data["department_location"])
            if snmp_data.get("suggested_device_type"):
                specs.suggested_device_type = str(snmp_data["suggested_device_type"])
            if snmp_data.get("printer_toner_pct") is not None:
                specs.printer_toner_pct = int(snmp_data["printer_toner_pct"])
            if snmp_data.get("printer_page_count") is not None:
                specs.printer_page_count = int(snmp_data["printer_page_count"])
            fp_method = "SNMP"

    # Passive Security Posture & SSL Certificate Expiry Check (100% read-only)
    if probe.alive:
        sec = await asyncio.to_thread(
            audit_host_security_sync,
            ip,
            effective_ports,
            specs.suggested_device_type or device_type,
            False,
            1.4,
        )
        specs.tls_version = sec.get("tls_version")
        specs.ssl_cert_expiry = sec.get("ssl_cert_expiry")
        specs.ssl_cert_issuer = sec.get("ssl_cert_issuer")
        specs.security_risk = sec.get("security_risk")
        specs.security_findings = sec.get("security_findings")

    if snmp_ok and (specs.suggested_device_type in ("Printer", "Switch", "Router", "Access Point") or specs.serial_number):
        specs.error = None
        return specs

    if not cred_list:
        if probe.alive:
            specs.error = (
                "Fingerprinted without admin login — add Domain Admin or run GPO Agent for CPU/RAM/Serial/User"
                if fp_method
                else "No admin credentials provided; recorded basic discovery"
            )
        return specs

    # Choose protocol order based on open ports and device type
    eff_type = specs.suggested_device_type or device_type
    is_net_or_linux = eff_type in ("Switch", "Router", "Access Point")
    is_printer = eff_type == "Printer"
    prefer_ssh = (
        (22 in effective_ports and winrm_port not in effective_ports and 5985 not in effective_ports)
        or (is_net_or_linux and 22 in effective_ports)
    )

    if is_printer and 22 not in effective_ports and 5985 not in effective_ports:
        specs.error = None
        return specs

    errors: List[str] = []

    def _apply_windows_data(data: dict, method_name: str) -> None:
        specs.alive = True
        specs.method = method_name
        specs.hostname = data.get("hostname") or specs.hostname
        if data.get("mac_address") and not specs.mac_address:
            specs.mac_address = str(data.get("mac_address")).strip().replace("-", ":").upper()
        specs.domain_workgroup = data.get("domain_workgroup")
        specs.os_firmware = data.get("os_firmware")
        specs.os_build = str(data.get("os_build")) if data.get("os_build") else None
        specs.manufacturer = data.get("manufacturer")
        specs.model = data.get("model")
        specs.vendor = specs.vendor or lookup_oui_vendor(specs.mac_address) or specs.manufacturer
        specs.serial_number = data.get("serial_number")
        specs.cpu_model = data.get("cpu_model")
        specs.cpu_cores = data.get("cpu_cores")
        specs.ram_gb = data.get("ram_gb")
        specs.storage_total_gb = data.get("storage_total_gb")
        specs.storage_free_gb = data.get("storage_free_gb")
        specs.disk_details = data.get("disk_details")
        specs.logged_in_user = data.get("logged_in_user")
        specs.uptime = data.get("uptime")
        sw = data.get("installed_software")
        if isinstance(sw, list) and sw:
            specs.installed_software = sw
        if specs.os_firmware and "server" in specs.os_firmware.lower():
            specs.suggested_device_type = "Server"
        elif specs.os_firmware and "windows" in specs.os_firmware.lower():
            specs.suggested_device_type = "PC"

    winrm_open = (winrm_port in effective_ports) or await check_tcp_port(
        ip, winrm_port, timeout=1.3
    )
    rpc_open = sys.platform.startswith("win") and (
        135 in effective_ports
        or 445 in effective_ports
        or 3389 in effective_ports
        or (known_open_ports and (135 in known_open_ports or 445 in known_open_ports))
        or await check_tcp_port(ip, 135, timeout=1.3)
    )
    ssh_open = (ssh_port in effective_ports) or (22 in effective_ports)

    win_creds = [c for c in cred_list if "switch / linux ssh" not in c[2].lower()] or cred_list
    ssh_creds = sorted(
        cred_list,
        key=lambda c: 0 if ("switch / linux ssh" in c[2].lower() or c[2] in ("Manual Override", "Device Stored")) else 1,
    )

    async def _try_winrm() -> bool:
        if not winrm_open:
            errors.append(f"WinRM: port {winrm_port} closed/filtered")
            return False
        for cand_u, cand_p, cand_src in win_creds:
            try:
                data = await asyncio.to_thread(_collect_winrm_sync, ip, cand_u, cand_p, winrm_port)
                _apply_windows_data(data, "WinRM")
                return True
            except Exception as exc:
                errors.append(f"WinRM ({cand_src}): {exc}")
        return False

    async def _try_wmi_dcom() -> bool:
        if not rpc_open:
            return False
        for cand_u, cand_p, cand_src in win_creds:
            try:
                data = await asyncio.to_thread(
                    _collect_wmi_dcom_sync, ip, cand_u, cand_p, specs.hostname
                )
                _apply_windows_data(data, "WMI/DCOM")
                return True
            except Exception as exc:
                errors.append(f"WMI/DCOM ({cand_src}): {exc}")
                # If RPC/firewall timed out, trying more passwords won't help
                if "timed out" in str(exc).lower() or "rpc server is unavailable" in str(exc).lower():
                    break
        return False

    async def _try_ssh() -> bool:
        if not ssh_open and not prefer_ssh:
            return False
        for cand_u, cand_p, cand_src in ssh_creds:
            try:
                data = await asyncio.to_thread(_collect_ssh_sync, ip, cand_u, cand_p, ssh_port)
                if not data:
                    errors.append(f"SSH ({cand_src}): connected but no specs parsed")
                    continue
                specs.alive = True
                specs.method = "SSH"
                specs.hostname = data.get("hostname") or specs.hostname
                specs.os_firmware = data.get("os_firmware")
                specs.os_build = data.get("os_build")
                specs.cpu_model = data.get("cpu_model")
                specs.cpu_cores = data.get("cpu_cores")
                specs.ram_gb = data.get("ram_gb")
                specs.storage_total_gb = data.get("storage_total_gb")
                specs.storage_free_gb = data.get("storage_free_gb")
                specs.manufacturer = data.get("manufacturer")
                specs.model = data.get("model")
                specs.vendor = specs.vendor or specs.manufacturer
                specs.serial_number = data.get("serial_number")
                specs.logged_in_user = data.get("logged_in_user")
                specs.uptime = data.get("uptime")
                if data.get("suggested_device_type"):
                    specs.suggested_device_type = data.get("suggested_device_type")
                return True
            except Exception as exc:
                errors.append(f"SSH ({cand_src}): {exc}")
        return False

    ok = False
    if prefer_ssh:
        ok = await _try_ssh()
        if not ok and winrm_open:
            ok = await _try_winrm()
        if not ok and not is_net_or_linux:
            ok = await _try_wmi_dcom()
    else:
        ok = await _try_winrm()
        if not ok:
            ok = await _try_wmi_dcom()
        if not ok and ssh_open:
            ok = await _try_ssh()

    if not ok and errors:
        joined = " | ".join(errors)
        jl = joined.lower()
        if "access is denied" in jl or "rejected" in jl or "authentication failed" in jl:
            if fp_method:
                specs.error = f"{fp_method} collected OS/Domain — needs Domain Admin or GPO Agent for CPU/RAM/Serial/User"
            else:
                specs.error = "Admin credentials rejected — add Domain Admin in Vault or deploy GPO Agent"
        elif "timed out" in jl or "rpc server is unavailable" in jl:
            if fp_method:
                specs.error = f"{fp_method} collected OS/Domain — firewall blocks WinRM/WMI (use GPO Agent)"
            else:
                specs.error = "Target firewall blocks WinRM/WMI — deploy GPO Agent for full specs"
        else:
            specs.error = joined[:240]

    return specs


async def run_remote_command(
    ip: str,
    device_type: str,
    command: str,
    username: str,
    password: str,
    ssh_port: int = 22,
    winrm_port: int = 5985,
) -> Tuple[bool, str, str, str]:
    """Execute a diagnostic command via WinRM or SSH and return (ok, method, stdout, stderr)."""
    is_net_or_linux = device_type in ("Switch", "Router", "Access Point")
    probe = await probe_single_host(ip, ports=[ssh_port, winrm_port], resolve_dns=False)

    prefer_ssh = (
        (ssh_port in probe.open_ports and winrm_port not in probe.open_ports)
        or (is_net_or_linux and ssh_port in probe.open_ports)
    )

    if prefer_ssh:
        ok, out, err = await asyncio.to_thread(_run_ssh_command_sync, ip, username, password, command, ssh_port)
        return ok, "SSH", out, err

    ok, out, err = await asyncio.to_thread(_run_winrm_command_sync, ip, username, password, command, winrm_port)
    if not ok and ssh_port in probe.open_ports:
        ok2, out2, err2 = await asyncio.to_thread(_run_ssh_command_sync, ip, username, password, command, ssh_port)
        if ok2 or not err:
            return ok2, "SSH", out2, err2
    return ok, "WinRM", out, err
