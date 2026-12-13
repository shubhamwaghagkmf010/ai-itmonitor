"""Password rules that an administrator can tighten, and the record of past passwords."""
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy.orm import Session

from backend.app.core.security import check_password_policy, get_password_hash, verify_password
from backend.app.models.entities import PasswordHistory, User
from backend.app.services.settings_store import get_setting

HISTORY_KEEP = 25  # the setting allows at most 24 remembered passwords, plus the current one


def problem_for(db: Session, password: str, email: Optional[str], user: Optional[User] = None,
                check_history: bool = False) -> Optional[str]:
    """Why this password cannot be used, or None."""
    problem = check_password_policy(password, email, min_length=get_setting(db, "password_min_length"))
    if problem or not (check_history and user is not None):
        return problem
    n = get_setting(db, "password_history")
    if n <= 0:
        return None
    recent = [r.hashed_password for r in
              db.query(PasswordHistory).filter(PasswordHistory.user_id == user.id)
              .order_by(PasswordHistory.id.desc()).limit(n).all()]
    for old in [user.hashed_password] + recent:
        if verify_password(password, old):
            return f"Choose a password you have not used recently (the last {n} are remembered)."
    return None


def apply_password(db: Session, user: User, new_password: str) -> None:
    """Sets the password and remembers it. The caller commits."""
    if user.hashed_password and not db.query(PasswordHistory.id).filter(
            PasswordHistory.user_id == user.id, PasswordHistory.hashed_password == user.hashed_password).first():
        db.add(PasswordHistory(user_id=user.id, hashed_password=user.hashed_password))  # the one being replaced
        db.flush()
    user.hashed_password = get_password_hash(new_password)
    user.password_changed_at = datetime.now(timezone.utc)
    db.add(PasswordHistory(user_id=user.id, hashed_password=user.hashed_password))
    db.flush()
    old = (db.query(PasswordHistory.id).filter(PasswordHistory.user_id == user.id)
           .order_by(PasswordHistory.id.desc()).offset(HISTORY_KEEP).all())
    if old:
        db.query(PasswordHistory).filter(PasswordHistory.id.in_([r[0] for r in old])).delete(synchronize_session=False)


def is_expired(db: Session, user: User) -> bool:
    days = get_setting(db, "password_expiry_days")
    if not days:
        return False
    since = user.password_changed_at or user.created_at
    if since is None:
        return False
    if since.tzinfo is None:
        since = since.replace(tzinfo=timezone.utc)
    return datetime.now(timezone.utc) - since > timedelta(days=days)
