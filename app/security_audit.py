"""Passive LAN Security Posture & Internal SSL/TLS Certificate Expiry Auditor.

100% safe and read-only for internal hospital/office networks:
  - Inspects TLS/SSL certificates on open HTTPS port 443 (issuer, expiry, TLS version)
    using Python stdlib `ssl` + `cryptography.x509`.
  - Evaluates risky open services (Telnet 23, FTP 21, legacy TLS 1.0/1.1, expired/expiring
    SSL certificates, HTTP-only network gear admin panels).
"""

from datetime import datetime, timezone
import socket
import ssl
import warnings
from typing import Dict, List, Optional, Sequence, Tuple

from cryptography import x509
from cryptography.utils import CryptographyDeprecationWarning
from cryptography.x509.oid import NameOID


def _name_cn_or_org(name: x509.Name) -> str:
    for oid in (NameOID.COMMON_NAME, NameOID.ORGANIZATION_NAME):
        attrs = name.get_attributes_for_oid(oid)
        if attrs:
            val = str(attrs[0].value).strip()
            if val:
                return val
    return name.rfc4514_string()[:120]


def probe_tls_certificate(ip: str, port: int = 443, timeout: float = 1.6) -> Dict[str, object]:
    """Connect passively over TLS to extract certificate expiry, issuer, and negotiated TLS version."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    # Allow older internal switches/printers/iLO to negotiate so we can report legacy TLS!
    try:
        ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
    except Exception:
        pass
    try:
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except Exception:
        pass

    raw_sock = None
    tls_sock = None
    try:
        raw_sock = socket.create_connection((ip, port), timeout=timeout)
        raw_sock.settimeout(timeout)
        tls_sock = ctx.wrap_socket(raw_sock, server_hostname=ip)
        tls_ver = tls_sock.version() or ""
        der_bytes = tls_sock.getpeercert(binary_form=True)
        if not der_bytes:
            return {"tls_version": tls_ver or None}

        with warnings.catch_warnings():
            warnings.simplefilter("ignore", CryptographyDeprecationWarning)
            cert = x509.load_der_x509_certificate(der_bytes)
        not_after = getattr(cert, "not_valid_after_utc", None)
        if not_after is None:
            not_after = cert.not_valid_after.replace(tzinfo=timezone.utc)
        now = datetime.now(timezone.utc)
        days_left = int((not_after - now).total_seconds() // 86400)
        issuer = _name_cn_or_org(cert.issuer)
        subject = _name_cn_or_org(cert.subject)
        return {
            "tls_version": tls_ver or None,
            "ssl_cert_expiry": not_after.strftime("%Y-%m-%d"),
            "ssl_cert_issuer": issuer[:150] if issuer else None,
            "ssl_cert_subject": subject[:150] if subject else None,
            "ssl_days_left": days_left,
            "ssl_self_signed": (cert.issuer == cert.subject),
        }
    except Exception:
        return {}
    finally:
        for s in (tls_sock, raw_sock):
            if s is not None:
                try:
                    s.close()
                except Exception:
                    pass


def evaluate_security_findings(
    open_ports: Sequence[int],
    tls_version: Optional[str] = None,
    ssl_days_left: Optional[int] = None,
    ssl_cert_expiry: Optional[str] = None,
    device_type: str = "PC",
) -> Tuple[str, List[str]]:
    """Return `(risk_level, findings_list)` where risk_level is 'High', 'Medium', or 'Low'."""
    ports = set(open_ports or ())
    findings: List[str] = []
    high = False
    medium = False

    if 23 in ports:
        high = True
        findings.append("Telnet (TCP 23) is open — sends admin credentials in plain text; disable and use SSH.")
    if 21 in ports:
        high = True
        findings.append("Unencrypted FTP (TCP 21) is open — consider SFTP/FTPS or disable unused FTP service.")

    if tls_version:
        tl = tls_version.upper()
        if "TLSV1.0" in tl or "TLSV1.1" in tl or tl in ("TLSV1", "SSLV3", "SSLV2"):
            high = True
            findings.append(f"Deprecated {tls_version} protocol negotiated on HTTPS — upgrade to TLS 1.2+.")

    if ssl_days_left is not None:
        exp_lbl = f" ({ssl_cert_expiry})" if ssl_cert_expiry else ""
        if ssl_days_left < 0:
            high = True
            findings.append(f"SSL certificate EXPIRED {abs(ssl_days_left)} day(s) ago{exp_lbl}.")
        elif ssl_days_left <= 30:
            medium = True
            findings.append(f"SSL certificate expiring in {ssl_days_left} day(s){exp_lbl}.")

    if device_type in ("Switch", "Router", "Access Point") and 80 in ports and 443 not in ports:
        medium = True
        findings.append("HTTP-only management interface (TCP 80 without HTTPS 443).")

    if high:
        return "High", findings
    if medium:
        return "Medium", findings
    return "Low", findings


def audit_host_security_sync(
    ip: str,
    open_ports: Sequence[int],
    device_type: str = "PC",
    check_risky_ports: bool = False,
    timeout: float = 1.4,
) -> Dict[str, object]:
    """Run passive security & SSL certificate check for a single live host."""
    ports = set(open_ports or ())
    if check_risky_ports:
        for p in (21, 23, 443):
            if p not in ports:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(0.55)
                try:
                    if s.connect_ex((ip, p)) == 0:
                        ports.add(p)
                except OSError:
                    pass
                finally:
                    try:
                        s.close()
                    except OSError:
                        pass

    tls_info: Dict[str, object] = {}
    if 443 in ports:
        tls_info = probe_tls_certificate(ip, port=443, timeout=timeout)

    risk, findings = evaluate_security_findings(
        open_ports=sorted(ports),
        tls_version=tls_info.get("tls_version"),
        ssl_days_left=tls_info.get("ssl_days_left"),
        ssl_cert_expiry=tls_info.get("ssl_cert_expiry"),
        device_type=device_type,
    )
    return {
        "open_ports": sorted(ports),
        "tls_version": tls_info.get("tls_version"),
        "ssl_cert_expiry": tls_info.get("ssl_cert_expiry"),
        "ssl_cert_issuer": tls_info.get("ssl_cert_issuer"),
        "ssl_days_left": tls_info.get("ssl_days_left"),
        "security_risk": risk,
        "security_findings": findings,
    }
