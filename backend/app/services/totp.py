"""Time-based one-time passwords (RFC 6238), the six-digit codes authenticator apps show. Standard library only."""
import base64
import hashlib
import hmac
import secrets
import struct
import time
from typing import Optional
from urllib.parse import quote

STEP_SECONDS = 30
DIGITS = 6


def new_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii")  # 160 bits, 32 characters


def _code(secret: str, counter: int) -> str:
    key = base64.b32decode(secret.upper() + "=" * (-len(secret) % 8))
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    number = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** DIGITS)
    return str(number).zfill(DIGITS)


def verify(secret: str, supplied: str, last_step: Optional[int] = None, now: Optional[float] = None,
           window: int = 1) -> Optional[int]:
    """The time step the code belongs to if it is right and has not been used, else None. One step either way
    is accepted for clock drift; a step at or before the last one accepted is refused, so a code works once."""
    supplied = (supplied or "").strip().replace(" ", "")
    if len(supplied) != DIGITS or not supplied.isdigit():
        return None
    current = int((time.time() if now is None else now) // STEP_SECONDS)
    for step in range(current - window, current + window + 1):
        if last_step is not None and step <= last_step:
            continue
        if hmac.compare_digest(_code(secret, step), supplied):
            return step
    return None


def provisioning_uri(email: str, secret: str, issuer: str = "AI-ITMonitor") -> str:
    return (f"otpauth://totp/{quote(issuer)}:{quote(email)}?secret={secret}&issuer={quote(issuer)}"
            f"&algorithm=SHA1&digits={DIGITS}&period={STEP_SECONDS}")


def new_recovery_codes(n: int = 8) -> list:
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # no look-alikes
    return ["".join(secrets.choice(alphabet) for _ in range(10)) for _ in range(n)]
