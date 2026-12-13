"""Browser sessions: one row per sign-in, so a single session can be ended without logging out the rest."""
import uuid
from datetime import datetime, timedelta, timezone
from typing import List, Optional

from sqlalchemy.orm import Session

from backend.app.core.config import settings
from backend.app.core.netutil import client_ip
from backend.app.core.security import create_access_token
from backend.app.models.entities import User, UserSession
from backend.app.services.settings_store import get_setting

TOUCH_EVERY = timedelta(seconds=60)  # last_seen is refreshed at most this often, so reads do not become writes


def _aware(dt):
    if dt is not None and dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def issue_token(db: Session, user: User, request=None) -> str:
    """Creates the session row and the token that names it."""
    now = datetime.now(timezone.utc)
    lifetime = timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    sid = str(uuid.uuid4())
    ua = ""
    ip = None
    if request is not None:
        ip = client_ip(request) or None
        ua = (request.headers.get("user-agent") or "")[:255]
    db.add(UserSession(id=sid, user_id=user.id, created_at=now, last_seen=now, expires_at=now + lifetime,
                       ip_address=ip, user_agent=ua))
    db.commit()
    return create_access_token(user.email, expires_delta=lifetime, token_version=user.token_version or 0,
                               session_id=sid)


def check_session(db: Session, user: User, sid: str) -> Optional[str]:
    """None if the session may continue, otherwise the reason it may not."""
    row = db.get(UserSession, sid)
    now = datetime.now(timezone.utc)
    if row is None or row.user_id != user.id:
        return "unknown session"
    if row.revoked_at is not None:
        return "revoked"
    if _aware(row.expires_at) <= now:
        return "expired"
    idle = get_setting(db, "session_idle_minutes")
    last = _aware(row.last_seen) or now
    if idle and now - last > timedelta(minutes=idle):
        row.revoked_at = now
        row.revoked_by = "idle-timeout"
        db.commit()
        return "idle"
    if now - last > TOUCH_EVERY:
        row.last_seen = now
        db.commit()
    return None


def revoke(db: Session, row: UserSession, by: str) -> None:
    if row.revoked_at is None:
        row.revoked_at = datetime.now(timezone.utc)
        row.revoked_by = by[:255]


def revoke_all_for_user(db: Session, user_id: int, by: str, except_sid: Optional[str] = None) -> int:
    n = 0
    for row in db.query(UserSession).filter(UserSession.user_id == user_id, UserSession.revoked_at.is_(None)).all():
        if row.id != except_sid:
            revoke(db, row, by)
            n += 1
    return n


def active_sessions(db: Session, user_id: Optional[int] = None) -> List[UserSession]:
    now = datetime.now(timezone.utc)
    q = db.query(UserSession).filter(UserSession.revoked_at.is_(None), UserSession.expires_at > now)
    if user_id is not None:
        q = q.filter(UserSession.user_id == user_id)
    return q.order_by(UserSession.last_seen.desc()).all()


def purge_old(db: Session, keep_days: int = 30) -> int:
    cutoff = datetime.now(timezone.utc) - timedelta(days=keep_days)
    n = db.query(UserSession).filter((UserSession.expires_at < cutoff) | (UserSession.revoked_at < cutoff)).delete(
        synchronize_session=False)
    db.commit()
    return n
