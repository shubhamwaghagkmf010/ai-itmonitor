from datetime import datetime, timezone, timedelta
from typing import List, Optional
from fastapi import APIRouter, Depends, Form, HTTPException, status, Request
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy import func
from sqlalchemy.orm import Session
from backend.app.core.database import get_db
from backend.app.core.netutil import client_ip
from backend.app.core.ratelimit import SlidingWindowLimiter
from backend.app.core.security import (
    verify_password, create_access_token, get_password_hash, check_password_policy,
)
from pydantic import BaseModel, Field
from backend.app.models.entities import User, AuditLog, DEFAULT_PERMISSIONS, DEFAULT_WIDGETS
from backend.app.api.deps import get_current_user
from backend.app.services import sessions as session_service
from backend.app.services import totp

router = APIRouter()

from backend.app.services.settings_store import get_setting
from backend.app.services.password_policy import problem_for, apply_password, is_expired

# Attempts, not failures: a burst of either kind from one address or against one account is refused
# before any password is checked. Per-address stops one machine trying many accounts, per-account
# stops many machines (or one behind a proxy) hammering a single account.
_login_ip_limit = SlidingWindowLimiter(30, 60)
_login_user_limit = SlidingWindowLimiter(10, 60)
_password_change_limit = SlidingWindowLimiter(5, 60)

_dummy_hash = None


def _timing_hash() -> str:
    """A real bcrypt hash to check against when the account does not exist, so an unknown user costs
    as much time as a wrong password and the response time does not reveal which accounts exist."""
    global _dummy_hash
    if _dummy_hash is None:
        _dummy_hash = get_password_hash("not-a-real-account-password")
    return _dummy_hash


def _aware(dt):
    if dt is not None and dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def log_auth_event(db: Session, actor: str, action: str, result: str, ip: str):
    try:
        log = AuditLog(
            actor_email=(actor or "")[:255],
            action=action,
            target=(actor or "")[:255],
            result=result,
            ip_address=ip or "internal",
            details={}
        )
        db.add(log)
        db.commit()
    except Exception:
        db.rollback()


def _profile(user: User) -> dict:
    role_str = (user.role or "OPERATOR").upper()
    effective_perms = user.permissions if (user.permissions and isinstance(user.permissions, list)) else DEFAULT_PERMISSIONS.get(role_str, [])
    effective_widgets = user.widget_permissions if (user.widget_permissions and isinstance(user.widget_permissions, dict)) else DEFAULT_WIDGETS.get(role_str, {})
    return {
        "id": user.id,
        "email": user.email,
        "full_name": user.full_name or "",
        "role": role_str,
        "permissions": effective_perms,
        "widget_permissions": effective_widgets,
        "must_change_password": bool(getattr(user, "must_change_password", False)),
        "totp_enabled": bool(user.totp_enabled),
    }


def _count_failure(db: Session, user: User, now) -> None:
    user.failed_login_attempts = (user.failed_login_attempts or 0) + 1
    if user.failed_login_attempts >= get_setting(db, "max_failed_logins"):
        user.locked_until = now + timedelta(minutes=get_setting(db, "lockout_minutes"))
    db.commit()


def _check_second_factor(db: Session, user: User, supplied, now, ip: str) -> None:
    """Called once the password is right. A wrong code counts against the same lockout as a wrong password,
    so six-digit codes cannot be guessed their way through."""
    code = (supplied or "").strip()
    if not code:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED,
                            detail={"code": "otp_required", "message": "Enter the 6-digit code from your authenticator app."},
                            headers={"WWW-Authenticate": "Bearer"})
    step = totp.verify(user.totp_secret or "", code, user.totp_last_step)
    if step is not None:
        user.totp_last_step = step
        return
    if _use_recovery_code(user, code):
        log_auth_event(db, user.email, "RECOVERY_CODE_USED", "SUCCESS", ip)
        return
    _count_failure(db, user, now)
    log_auth_event(db, user.email, "LOGIN_2FA_FAILED", "FAILED", ip)
    raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED,
                        detail={"code": "otp_invalid", "message": "That code is not correct."},
                        headers={"WWW-Authenticate": "Bearer"})


def _use_recovery_code(user: User, code: str) -> bool:
    normalised = code.replace("-", "").replace(" ", "").upper()
    if len(normalised) != 10:
        return False
    remaining = list(user.totp_recovery or [])
    for h in remaining:
        if verify_password(normalised, h):
            remaining.remove(h)
            user.totp_recovery = remaining  # each recovery code works once
            return True
    return False


@router.post("/login")
def login(request: Request, db: Session = Depends(get_db), form_data: OAuth2PasswordRequestForm = Depends(),
          otp: Optional[str] = Form(None)):
    ip = client_ip(request) or "unknown"
    username = (form_data.username or "").strip()

    if not _login_ip_limit.allow(ip) or not _login_user_limit.allow(username.lower()):
        log_auth_event(db, username, "LOGIN_RATE_LIMITED", "DENIED", ip)
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                            detail="Too many login attempts. Wait a minute and try again.",
                            headers={"Retry-After": "60"})

    user = db.query(User).filter(func.lower(User.email) == username.lower()).first()
    now = datetime.now(timezone.utc)

    if user and user.locked_until and _aware(user.locked_until) <= now:
        # The lock has run out: start counting from zero again, otherwise the very next typo would re-lock.
        user.failed_login_attempts = 0
        user.locked_until = None
        db.commit()

    # Check the password (or a stand-in) in every case, so the work done does not depend on the account.
    password_ok = verify_password(form_data.password, user.hashed_password if user else _timing_hash())

    if user and user.locked_until and _aware(user.locked_until) > now:
        # Locked: the attempt is refused whatever the password was, and does not extend the lock.
        log_auth_event(db, user.email, "LOGIN_BLOCKED_LOCKED", "DENIED", ip)
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account temporarily locked. Try again later.")

    if not user or not password_ok:
        if user:
            _count_failure(db, user, now)
        log_auth_event(db, username, "LOGIN_FAILED", "FAILED", ip)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect email or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not user.is_active:
        log_auth_event(db, user.email, "LOGIN_BLOCKED_INACTIVE", "DENIED", ip)
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account is disabled. Contact Main Admin.")

    if user.totp_enabled:
        _check_second_factor(db, user, otp, now, ip)

    user.failed_login_attempts = 0
    user.locked_until = None
    user.last_login = now
    if not user.must_change_password and is_expired(db, user):
        user.must_change_password = True  # the password is older than the allowed age: choose a new one now
        log_auth_event(db, user.email, "PASSWORD_EXPIRED", "SUCCESS", ip)
    db.commit()

    token = session_service.issue_token(db, user, request)
    log_auth_event(db, user.email, "LOGIN_SUCCESS", "SUCCESS", ip)

    return {"access_token": token, "token_type": "bearer", "user": _profile(user)}


@router.get("/me")
def get_current_user_profile(current_user: User = Depends(get_current_user)):
    return _profile(current_user)


class PasswordChange(BaseModel):
    current_password: str = Field(max_length=1024)
    new_password: str = Field(max_length=1024)


@router.post("/change-password")
def change_password(body: PasswordChange, request: Request, current_user: User = Depends(get_current_user),
                    db: Session = Depends(get_db)):
    ip = client_ip(request) or "unknown"
    # Only wrong guesses of the current password count: a stolen token must not be able to grind through them.
    if _password_change_limit.is_limited(current_user.email.lower()):
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                            detail="Too many attempts. Wait a minute and try again.", headers={"Retry-After": "60"})
    if not verify_password(body.current_password, current_user.hashed_password):
        _password_change_limit.record(current_user.email.lower())
        log_auth_event(db, current_user.email, "PASSWORD_CHANGE_FAILED", "FAILED", ip)
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Current password is incorrect")
    problem = problem_for(db, body.new_password, current_user.email, user=current_user, check_history=True)
    if problem:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=problem)
    if verify_password(body.new_password, current_user.hashed_password):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="The new password must be different from the current one")

    apply_password(db, current_user, body.new_password)
    current_user.must_change_password = False
    # Every other session (including a thief's) ends; this one carries on with the fresh token below.
    current_user.token_version = (current_user.token_version or 0) + 1
    db.commit()
    log_auth_event(db, current_user.email, "PASSWORD_CHANGED", "SUCCESS", ip)
    session_service.revoke_all_for_user(db, current_user.id, "password-change")
    db.commit()
    return {"ok": True, "access_token": session_service.issue_token(db, current_user, request)}


@router.post("/logout-all")
def logout_everywhere(request: Request, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Ends every session of the calling user, on all devices, including this one."""
    current_user.token_version = (current_user.token_version or 0) + 1
    session_service.revoke_all_for_user(db, current_user.id, "logout-all")
    db.commit()
    log_auth_event(db, current_user.email, "LOGOUT_ALL", "SUCCESS", client_ip(request) or "unknown")
    return {"ok": True}


@router.post("/logout")
def logout(request: Request, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Ends this session only; the user's other browsers stay signed in."""
    sid = getattr(current_user, "current_session_id", None)
    if sid:
        row = db.get(session_service.UserSession, sid)
        if row is not None:
            session_service.revoke(db, row, current_user.email)
            db.commit()
    return {"ok": True}


@router.get("/sessions")
def my_sessions(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    sid = getattr(current_user, "current_session_id", None)
    return [{"id": r.id, "ip": r.ip_address or "-", "user_agent": r.user_agent or "-",
             "created_at": r.created_at.isoformat() if r.created_at else None,
             "last_seen": r.last_seen.isoformat() if r.last_seen else None, "current": r.id == sid}
            for r in session_service.active_sessions(db, current_user.id)]


# --- two-factor sign-in ---------------------------------------------------------------------------------------

class PasswordOnly(BaseModel):
    password: str = Field(max_length=1024)


class CodeBody(BaseModel):
    code: str = Field(max_length=32)


class DisableBody(BaseModel):
    password: str = Field(max_length=1024)
    code: str = Field(max_length=32)


def _reauthenticate(db: Session, user: User, password: str, request: Request) -> None:
    if _password_change_limit.is_limited(user.email.lower()):
        raise HTTPException(status_code=429, detail="Too many attempts. Wait a minute and try again.", headers={"Retry-After": "60"})
    if not verify_password(password, user.hashed_password):
        _password_change_limit.record(user.email.lower())
        log_auth_event(db, user.email, "REAUTH_FAILED", "FAILED", client_ip(request) or "unknown")
        raise HTTPException(status_code=400, detail="Password is incorrect")


@router.post("/2fa/setup")
def twofa_setup(body: PasswordOnly, request: Request, current_user: User = Depends(get_current_user),
                db: Session = Depends(get_db)):
    """Starts enrolment: makes a new secret to type or scan into an authenticator app. Two-factor stays off
    until a code from the app is confirmed with /2fa/enable."""
    if current_user.totp_enabled:
        raise HTTPException(status_code=400, detail="Two-factor sign-in is already on. Turn it off first to enrol a new device.")
    _reauthenticate(db, current_user, body.password, request)
    current_user.totp_secret = totp.new_secret()
    db.commit()
    return {"secret": current_user.totp_secret, "otpauth_uri": totp.provisioning_uri(current_user.email, current_user.totp_secret)}


@router.post("/2fa/enable")
def twofa_enable(body: CodeBody, request: Request, current_user: User = Depends(get_current_user),
                 db: Session = Depends(get_db)):
    if current_user.totp_enabled:
        raise HTTPException(status_code=400, detail="Two-factor sign-in is already on.")
    if not current_user.totp_secret:
        raise HTTPException(status_code=400, detail="Start setup first.")
    if _password_change_limit.is_limited(current_user.email.lower()):
        raise HTTPException(status_code=429, detail="Too many attempts. Wait a minute and try again.", headers={"Retry-After": "60"})
    step = totp.verify(current_user.totp_secret, body.code)
    if step is None:
        _password_change_limit.record(current_user.email.lower())
        raise HTTPException(status_code=400, detail="That code is not correct. Check the phone's clock and try the next code.")
    codes = totp.new_recovery_codes()
    current_user.totp_enabled = True
    current_user.totp_last_step = step
    current_user.totp_recovery = [get_password_hash(c) for c in codes]
    db.commit()
    log_auth_event(db, current_user.email, "TWOFA_ENABLED", "SUCCESS", client_ip(request) or "unknown")
    return {"ok": True, "recovery_codes": codes}


@router.post("/2fa/disable")
def twofa_disable(body: DisableBody, request: Request, current_user: User = Depends(get_current_user),
                  db: Session = Depends(get_db)):
    if not current_user.totp_enabled:
        raise HTTPException(status_code=400, detail="Two-factor sign-in is not on.")
    _reauthenticate(db, current_user, body.password, request)
    step = totp.verify(current_user.totp_secret or "", body.code, current_user.totp_last_step)
    if step is None and not _use_recovery_code(current_user, body.code):
        _password_change_limit.record(current_user.email.lower())
        raise HTTPException(status_code=400, detail="That code is not correct.")
    if current_user.role == "ADMIN" and get_setting(db, "require_2fa_admin"):
        raise HTTPException(status_code=400, detail="Administrators are required to use two-factor sign-in.")
    current_user.totp_enabled = False
    current_user.totp_secret = None
    current_user.totp_recovery = None
    current_user.totp_last_step = None
    db.commit()
    log_auth_event(db, current_user.email, "TWOFA_DISABLED", "SUCCESS", client_ip(request) or "unknown")
    return {"ok": True}
