import hashlib
import hmac
import os
import re
import secrets
import string

from itsdangerous import BadSignature, URLSafeTimedSerializer

from . import config

_ALPHABET = string.ascii_letters + string.digits


def generate_key() -> str:
    """40-character cryptographically random connection key."""
    return "".join(secrets.choice(_ALPHABET) for _ in range(40))


def hash_key(key: str) -> str:
    # Keys carry ~238 bits of entropy, so a fast hash is appropriate (and allows indexed lookup).
    return hashlib.sha256(key.encode()).hexdigest()


def hash_password(pw: str) -> str:
    salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, 200_000)
    return f"{salt.hex()}:{dk.hex()}"


def verify_password(pw: str, stored: str) -> bool:
    try:
        salt_hex, dk_hex = stored.split(":")
        dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt_hex), 200_000)
        return hmac.compare_digest(dk.hex(), dk_hex)
    except Exception:
        return False


_session = URLSafeTimedSerializer(config.SECRET_KEY, salt="session")
_worker = URLSafeTimedSerializer(config.SECRET_KEY, salt="worker-token")


def make_session(user_id: int) -> str:
    return _session.dumps(user_id)


def read_session(token: str | None) -> int | None:
    if not token:
        return None
    try:
        return _session.loads(token, max_age=14 * 86400)
    except BadSignature:
        return None


def make_worker_token(tunnel_id: str) -> str:
    """Short-lived token that lets a Sentinel worker reach ONE tunnel. Never the connection key."""
    return _worker.dumps(tunnel_id)


def verify_worker_token(token: str, tunnel_id: str, max_age: int = 300) -> bool:
    try:
        return _worker.loads(token, max_age=max_age) == tunnel_id
    except BadSignature:
        return False


# ---- redaction -------------------------------------------------------------
_SENSITIVE_KEY = re.compile(
    r"^(.*[_-])?(password|passwd|pwd|secret|token|authorization|api[_-]?key|card[_-]?number|cvv|ssn)([_-].*)?$", re.I)
_BEARER = re.compile(r"(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", re.I)
_CARD = re.compile(r"\b(?:\d[ -]?){13,19}\b")


def redact_str(s: str) -> str:
    return _CARD.sub("[REDACTED-CARD]", _BEARER.sub(r"\1[REDACTED]", s))


def redact(obj):
    if isinstance(obj, dict):
        return {k: ("[REDACTED]" if _SENSITIVE_KEY.match(str(k)) else redact(v)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact(v) for v in obj]
    if isinstance(obj, str):
        return redact_str(obj)
    return obj
