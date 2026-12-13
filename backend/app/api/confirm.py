"""Dangerous actions (removing a machine, killing a process, running a remote action) can be made to ask
the person for their own password and a reason. It stops a stolen, unattended browser session from doing
damage and leaves a written reason in the audit log."""
from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from backend.app.api.deps import get_current_user, record_audit_event
from backend.app.core import netutil
from backend.app.core.database import get_db
from backend.app.core.ratelimit import SlidingWindowLimiter
from backend.app.core.security import verify_password
from backend.app.models.entities import User
from backend.app.services.settings_store import get_setting

_wrong_password = SlidingWindowLimiter(5, 60)


def confirm_dangerous(request: Request, db: Session = Depends(get_db),
                      user: User = Depends(get_current_user)) -> None:
    if not get_setting(db, "confirm_dangerous"):
        return
    password = request.headers.get("x-confirm-password")
    reason = (request.headers.get("x-action-reason") or "").strip()
    if not password or len(reason) < 3:
        raise HTTPException(status_code=status.HTTP_428_PRECONDITION_REQUIRED,
                            detail={"code": "confirmation_required",
                                    "message": "Enter your password and a short reason to continue."})
    key = (user.email or "").lower()
    if _wrong_password.is_limited(key):
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                            detail="Too many wrong passwords. Wait a minute and try again.", headers={"Retry-After": "60"})
    ip = netutil.client_ip(request) or "unknown"
    if not verify_password(password, user.hashed_password):
        _wrong_password.allow(key)  # only wrong guesses count
        record_audit_event(db, actor_email=user.email, action="DANGEROUS_ACTION_CONFIRM_FAILED",
                           target=f"{request.method} {request.url.path}", result="FAILED", ip_address=ip)
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                            detail={"code": "confirmation_failed", "message": "That password is not correct."})
    record_audit_event(db, actor_email=user.email, action="DANGEROUS_ACTION_CONFIRMED",
                       target=f"{request.method} {request.url.path}", ip_address=ip,
                       details={"reason": reason[:200]})
