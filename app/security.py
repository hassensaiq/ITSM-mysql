import base64
import hashlib
import hmac
import json
import os
import secrets
from functools import lru_cache
from typing import List, Optional, Sequence, Tuple

from cryptography.fernet import Fernet, InvalidToken

from app.database import DATA_DIR

KEY_FILE = DATA_DIR / ".fernet.key"


@lru_cache(maxsize=1)
def _get_fernet() -> Fernet:
    """Load or generate a persistent Fernet encryption key for credential storage."""
    env_key = os.getenv("NETTRACK_FERNET_KEY", "").strip()
    if env_key:
        return Fernet(env_key.encode("utf-8"))

    if KEY_FILE.exists():
        key_bytes = KEY_FILE.read_bytes().strip()
        if key_bytes:
            return Fernet(key_bytes)

    key_bytes = Fernet.generate_key()
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    KEY_FILE.write_bytes(key_bytes)
    try:
        os.chmod(KEY_FILE, 0o600)
    except OSError:
        pass
    return Fernet(key_bytes)


def encrypt_secret(plaintext: Optional[str]) -> Optional[str]:
    """Encrypt a plaintext password for storage at rest."""
    if plaintext is None:
        return None
    cleaned = plaintext.strip()
    if not cleaned:
        return None
    return _get_fernet().encrypt(cleaned.encode("utf-8")).decode("utf-8")


def decrypt_secret(ciphertext: Optional[str]) -> Optional[str]:
    """Decrypt a stored password; returns None if blank or invalid."""
    if not ciphertext:
        return None
    try:
        return _get_fernet().decrypt(ciphertext.encode("utf-8")).decode("utf-8")
    except (InvalidToken, ValueError):
        return None


def hash_admin_password(password: str) -> str:
    """Hash an IT admin password using PBKDF2-HMAC-SHA256 with a random 16-byte salt."""
    salt = secrets.token_bytes(16)
    iterations = 260_000
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return f"pbkdf2_sha256${iterations}${base64.b64encode(salt).decode('ascii')}${base64.b64encode(dk).decode('ascii')}"


def verify_admin_password(password: str, stored_hash: Optional[str]) -> bool:
    """Constant-time verification against a stored PBKDF2-HMAC-SHA256 hash."""
    if not password or not stored_hash:
        return False
    try:
        algo, iter_str, salt_b64, dk_b64 = stored_hash.split("$", 3)
        if algo != "pbkdf2_sha256":
            return False
        iterations = int(iter_str)
        salt = base64.b64decode(salt_b64.encode("ascii"))
        expected = base64.b64decode(dk_b64.encode("ascii"))
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def create_session_token(
    username: str,
    role: str = "Admin",
    full_name: Optional[str] = None,
    user_id: Optional[int] = None,
) -> str:
    """Create a Fernet-authenticated, timestamped session token for an IT staff user."""
    payload = json.dumps(
        {
            "u": username,
            "r": role,
            "f": full_name or username,
            "id": user_id,
            "n": secrets.token_hex(8),
        }
    ).encode("utf-8")
    return _get_fernet().encrypt(payload).decode("utf-8")


def verify_session_payload(token: Optional[str], max_age_seconds: int = 86400) -> Optional[dict]:
    """Verify a signed session token and return {username, role, full_name, user_id}."""
    if not token:
        return None
    try:
        raw = _get_fernet().decrypt(token.encode("utf-8"), ttl=max_age_seconds)
        data = json.loads(raw.decode("utf-8"))
        user = data.get("u")
        if not user:
            return None
        return {
            "username": str(user),
            "role": str(data.get("r") or "Admin"),
            "full_name": str(data.get("f") or user),
            "user_id": data.get("id"),
        }
    except (InvalidToken, ValueError, TypeError):
        return None


def verify_session_token(token: Optional[str], max_age_seconds: int = 86400) -> Optional[str]:
    """Verify a signed session token and return the username if valid & unexpired."""
    info = verify_session_payload(token, max_age_seconds=max_age_seconds)
    return info["username"] if info else None


def resolve_credential_candidates(
    device=None,
    vlan=None,
    override_user: Optional[str] = None,
    override_pass: Optional[str] = None,
    global_creds: Optional[Sequence[Tuple[Optional[str], Optional[str], str]]] = None,
) -> List[Tuple[str, str, str]]:
    """Build ordered, deduplicated (username, password, source) candidates:
    override -> device -> VLAN default -> global primary -> global fallback.
    """
    candidates: List[Tuple[str, str, str]] = []
    seen = set()

    def _add(user: Optional[str], pw: Optional[str], source: str) -> None:
        u = (user or "").strip()
        p = (pw or "").strip()
        if not u or not p:
            return
        key = (u.lower(), p)
        if key not in seen:
            seen.add(key)
            candidates.append((u, p, source))

    o_user = (override_user or "").strip() or None
    o_pass = (override_pass or "").strip() or None
    if o_user and o_pass:
        _add(o_user, o_pass, "Manual Override")

    if device is not None:
        d_user = (device.admin_username or device.rdp_username or "").strip() or None
        d_pass = decrypt_secret(getattr(device, "admin_password_enc", None))
        if o_user and not o_pass and d_pass:
            _add(o_user, d_pass, "Device (Username Override)")
        if not o_user and o_pass and d_user:
            _add(d_user, o_pass, "Device (Password Override)")
        if d_user and d_pass:
            _add(d_user, d_pass, "Device Stored")

    target_vlan = vlan or (device.vlan if device is not None else None)
    if target_vlan is not None:
        v_user = (getattr(target_vlan, "default_admin_user", None) or "").strip() or None
        v_pass = decrypt_secret(getattr(target_vlan, "default_admin_password_enc", None))
        eff_user = o_user or (device.admin_username if device else None) or v_user
        eff_pass = o_pass or v_pass
        if eff_user and eff_pass:
            _add(eff_user, eff_pass, "VLAN Default")
        if v_user and v_pass:
            _add(v_user, v_pass, "VLAN Default")

    if global_creds:
        for g_user, g_pass_enc_or_plain, g_source in global_creds:
            _add(g_user, g_pass_enc_or_plain, g_source)

    return candidates


def resolve_credentials(
    device=None,
    vlan=None,
    override_user: Optional[str] = None,
    override_pass: Optional[str] = None,
    global_creds: Optional[Sequence[Tuple[Optional[str], Optional[str], str]]] = None,
) -> Tuple[Optional[str], Optional[str], str]:
    """Resolve primary effective admin credentials (override -> device -> VLAN -> global)."""
    candidates = resolve_credential_candidates(
        device=device,
        vlan=vlan,
        override_user=override_user,
        override_pass=override_pass,
        global_creds=global_creds,
    )
    if candidates:
        return candidates[0]

    o_user = (override_user or "").strip() or None
    o_pass = (override_pass or "").strip() or None
    fallback_user = (
        o_user
        or (device.admin_username if device else None)
        or (device.rdp_username if device else None)
    )
    return fallback_user, o_pass, "None"
