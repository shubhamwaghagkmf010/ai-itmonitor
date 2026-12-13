"""Administration beyond user records: sessions, forced logout, unlock, bulk actions, settings, alerts, overview."""
from datetime import datetime, timezone
import csv
import io
from datetime import timedelta
from typing import Any, Dict, List, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.app.api.deps import require_permission
from backend.app.api.endpoints.admin import _audit, _check_may_touch, _deny, audit_query
from backend.app.core.csv_safe import csv_safe
from backend.app.core.database import get_db
from backend.app.models.entities import AuditLog, Machine, PasswordHistory, User, UserRole, UserSession
from backend.app.services.alerts import compute_alerts
from backend.app.core.config import settings as env_settings
from backend.app.core import netutil
from backend.app.services import sessions as session_service
from backend.app.services import settings_store

router = APIRouter()


def _iso(dt):
    return dt.isoformat() if dt else None


# --- sessions -------------------------------------------------------------------------------------------------

@router.get("/sessions")
def list_sessions(db: Session = Depends(get_db),
                  current_user: User = Depends(require_permission("admin.users_manage"))):
    users = {u.id: u for u in db.query(User).all()}
    sid = getattr(current_user, "current_session_id", None)
    return [{
        "id": r.id,
        "user_id": r.user_id,
        "email": users[r.user_id].email if r.user_id in users else "?",
        "role": users[r.user_id].role if r.user_id in users else "?",
        "ip": r.ip_address or "-",
        "user_agent": r.user_agent or "-",
        "created_at": _iso(r.created_at),
        "last_seen": _iso(r.last_seen),
        "expires_at": _iso(r.expires_at),
        "current": r.id == sid,
    } for r in session_service.active_sessions(db)]


@router.post("/sessions/{session_id}/revoke")
def revoke_session(session_id: str, request: Request, db: Session = Depends(get_db),
                   current_user: User = Depends(require_permission("admin.users_manage"))):
    row = db.get(UserSession, session_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Session not found")
    owner = db.get(User, row.user_id)
    if owner is not None:
        _check_may_touch(db, request, current_user, owner, "SESSION_REVOKED")
    session_service.revoke(db, row, current_user.email)
    db.commit()
    _audit(db, request, current_user, "SESSION_REVOKED", owner.email if owner else str(row.user_id),
           details={"session": session_id[:8], "ip": row.ip_address})
    return {"status": "success"}


# --- actions on users -----------------------------------------------------------------------------------------

@router.post("/users/{user_id}/force-logout")
def force_logout(user_id: int, request: Request, db: Session = Depends(get_db),
                 current_user: User = Depends(require_permission("admin.users_manage"))):
    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(status_code=404, detail="User not found")
    _check_may_touch(db, request, current_user, target, "FORCE_LOGOUT")
    _sign_out(db, target, current_user.email)
    db.commit()
    _audit(db, request, current_user, "FORCE_LOGOUT", target.email)
    return {"status": "success", "message": f"{target.email} was signed out everywhere"}


@router.post("/users/{user_id}/unlock")
def unlock_user(user_id: int, request: Request, db: Session = Depends(get_db),
                current_user: User = Depends(require_permission("admin.users_manage"))):
    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(status_code=404, detail="User not found")
    _check_may_touch(db, request, current_user, target, "USER_UNLOCKED")
    target.failed_login_attempts = 0
    target.locked_until = None
    db.commit()
    _audit(db, request, current_user, "USER_UNLOCKED", target.email)
    return {"status": "success"}


def _sign_out(db: Session, target: User, by: str) -> None:
    target.token_version = (target.token_version or 0) + 1
    session_service.revoke_all_for_user(db, target.id, by)


@router.post("/users/{user_id}/reset-2fa")
def reset_two_factor(user_id: int, request: Request, db: Session = Depends(get_db),
                     current_user: User = Depends(require_permission("admin.users_manage"))):
    """For a person who lost their phone: turns two-factor off for them and signs them out; they sign in
    with their password and enrol again."""
    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(status_code=404, detail="User not found")
    _check_may_touch(db, request, current_user, target, "TWOFA_RESET")
    target.totp_enabled, target.totp_secret, target.totp_recovery, target.totp_last_step = False, None, None, None
    _sign_out(db, target, current_user.email)
    db.commit()
    _audit(db, request, current_user, "TWOFA_RESET", target.email)
    return {"status": "success"}


class BulkRequest(BaseModel):
    ids: List[int] = Field(min_length=1, max_length=200)
    action: Literal["disable", "enable", "unlock", "force_logout", "delete"]


@router.post("/users/bulk")
def bulk_users(payload: BulkRequest, request: Request, db: Session = Depends(get_db),
               current_user: User = Depends(require_permission("admin.users_manage"))):
    """Applies one action to several users, all or nothing: every check runs before anything changes."""
    action = "USER_BULK_" + payload.action.upper()
    ids = sorted(set(payload.ids))
    targets = db.query(User).filter(User.id.in_(ids)).all()
    if len(targets) != len(ids):
        raise HTTPException(status_code=404, detail="One or more users were not found")
    for t in targets:
        _check_may_touch(db, request, current_user, t, action)
    removing = payload.action in ("disable", "delete")
    if removing and current_user.id in ids:
        _deny(db, request, current_user, action, current_user.email, "You cannot do this to your own account.", 400)
    if removing:
        leaving = {t.id for t in targets if t.role == UserRole.ADMIN and t.is_active}
        stay = db.query(User).filter(User.role == UserRole.ADMIN, User.is_active.is_(True),
                                     ~User.id.in_(leaving or {0})).count()
        if leaving and stay == 0:
            _deny(db, request, current_user, action, f"{len(targets)} users",
                  "That would leave no active administrator; the system must keep at least one.", 400)
    for t in targets:
        if payload.action == "disable":
            t.is_active = False
            _sign_out(db, t, current_user.email)
        elif payload.action == "enable":
            t.is_active = True
        elif payload.action == "unlock":
            t.failed_login_attempts, t.locked_until = 0, None
        elif payload.action == "force_logout":
            _sign_out(db, t, current_user.email)
        elif payload.action == "delete":
            db.query(UserSession).filter(UserSession.user_id == t.id).delete(synchronize_session=False)
            db.query(PasswordHistory).filter(PasswordHistory.user_id == t.id).delete(synchronize_session=False)
            db.delete(t)
    db.commit()
    _audit(db, request, current_user, action, f"{len(targets)} users",
           details={"users": sorted(t.email for t in targets)})
    return {"status": "success", "count": len(targets)}


# --- settings -------------------------------------------------------------------------------------------------

@router.get("/settings")
def read_settings(db: Session = Depends(get_db),
                  current_user: User = Depends(require_permission("admin.users_manage"))):
    return {"values": settings_store.get_all(db), "spec": settings_store.describe()}


@router.put("/settings")
def change_settings(changes: Dict[str, Any], request: Request, db: Session = Depends(get_db),
                    current_user: User = Depends(require_permission("admin.users_manage"))):
    """Only an administrator changes how the system is run. Nothing is saved unless every value is valid."""
    if current_user.role != UserRole.ADMIN:
        _deny(db, request, current_user, "SETTINGS_CHANGED", "settings", "Only an administrator can change settings.")
    if not changes or len(changes) > 30:
        raise HTTPException(status_code=422, detail="Send between 1 and 30 settings.")
    clean = {}
    for key, value in changes.items():
        try:
            clean[key] = settings_store.validate(key, value)
        except ValueError as e:
            raise HTTPException(status_code=422, detail=str(e))
    if clean.get("require_2fa_admin") and not current_user.totp_enabled:
        raise HTTPException(status_code=400, detail="Turn on two-factor sign-in for your own account first, "
                                                    "otherwise you would lock yourself out.")
    allow = clean.get("admin_ip_allowlist")
    if allow and not settings_store.ip_allowed(allow, netutil.client_ip(request) or ""):
        raise HTTPException(status_code=400, detail="That list does not include your own address, which would lock you out.")
    before = settings_store.get_all(db)
    for key, value in clean.items():
        settings_store.set_setting(db, key, value, current_user.email)
    _audit(db, request, current_user, "SETTINGS_CHANGED", ", ".join(sorted(clean)),
           details={k: {"from": before[k], "to": v} for k, v in clean.items() if before[k] != v})
    return {"status": "success", "values": settings_store.get_all(db)}


# --- audit export and alerts ----------------------------------------------------------------------------------

@router.get("/audit-logs/actions")
def audit_actions(db: Session = Depends(get_db), current_user: User = Depends(require_permission("admin.audit_view"))):
    return sorted(a for (a,) in db.query(AuditLog.action).distinct().all() if a)


@router.get("/audit-logs/export")
def export_audit(request: Request, q: Optional[str] = Query(None, max_length=100),
                 action: Optional[str] = Query(None, max_length=100), result: Optional[str] = Query(None, max_length=20),
                 actor: Optional[str] = Query(None, max_length=255), date_from: Optional[str] = Query(None, max_length=10),
                 date_to: Optional[str] = Query(None, max_length=10), db: Session = Depends(get_db),
                 current_user: User = Depends(require_permission("admin.audit_view"))):
    """The filtered log as a spreadsheet. Capped, and the export itself is recorded."""
    rows = (audit_query(db, q, action, result, actor, date_from, date_to)
            .order_by(AuditLog.timestamp.desc(), AuditLog.id.desc()).limit(50000).all())
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["time (UTC)", "actor", "action", "target", "result", "ip", "details"])
    for r in rows:
        w.writerow([csv_safe(v) for v in (r.timestamp.strftime("%Y-%m-%d %H:%M:%S") if r.timestamp else "", r.actor_email,
                                           r.action, r.target or "", r.result, r.ip_address or "", str(r.details or {}))])
    _audit(db, request, current_user, "AUDIT_EXPORTED", f"{len(rows)} rows",
           details={"filters": {k: v for k, v in dict(q=q, action=action, result=result, actor=actor,
                                                      date_from=date_from, date_to=date_to).items() if v}})
    return Response(out.getvalue(), media_type="text/csv",
                    headers={"Content-Disposition": 'attachment; filename="audit-log.csv"'})


@router.get("/alerts")
def alerts(hours: int = Query(24, ge=1, le=168), db: Session = Depends(get_db),
           current_user: User = Depends(require_permission("admin.audit_view"))):
    return {"hours": hours, "alerts": compute_alerts(db, hours)}


# --- overview -------------------------------------------------------------------------------------------------

def _backup_status() -> dict:
    folder = env_settings.BACKUP_DIR
    if not folder:
        return {"configured": False}
    import os
    try:
        files = [os.path.join(folder, f) for f in os.listdir(folder)]
        files = [f for f in files if os.path.isfile(f)]
        if not files:
            return {"configured": True, "found": False}
        newest = max(files, key=os.path.getmtime)
        age = datetime.now(timezone.utc).timestamp() - os.path.getmtime(newest)
        return {"configured": True, "found": True, "name": os.path.basename(newest),
                "size_mb": round(os.path.getsize(newest) / 1048576, 1), "age_hours": round(age / 3600, 1)}
    except OSError:
        return {"configured": True, "found": False, "error": "The backup folder cannot be read."}


@router.get("/overview")
def overview(db: Session = Depends(get_db), current_user: User = Depends(require_permission("admin.users_manage"))):
    from collections import Counter
    from backend.app.api.endpoints.agents import _latest_agent_version
    from backend.app.models.entities import AgentCommand
    from backend.app.services.settings_store import get_all, is_outdated
    now = datetime.now(timezone.utc)
    day_ago = now - timedelta(hours=24)

    def aware(dt):
        return dt.replace(tzinfo=timezone.utc) if dt is not None and dt.tzinfo is None else dt

    users = db.query(User).all()
    admins = [u for u in users if u.role == UserRole.ADMIN and u.is_active]
    cfg = get_all(db)
    logs = db.query(AuditLog).filter(AuditLog.timestamp >= day_ago).all()
    levels = Counter(a["severity"] for a in compute_alerts(db, 24))
    machines = db.query(Machine).all()
    online = sum(1 for m in machines if m.last_heartbeat and (now - aware(m.last_heartbeat)).total_seconds() < 25)
    versions = Counter(m.agent_version or "unknown" for m in machines)
    removing = db.query(AgentCommand.machine_id).filter(
        AgentCommand.command_type == "UNINSTALL_AGENT", AgentCommand.status.in_(("PENDING", "DISPATCHED"))).distinct().count()
    sessions = session_service.active_sessions(db)
    return {
        "users": {"total": len(users), "active": sum(1 for u in users if u.is_active),
                  "disabled": sum(1 for u in users if not u.is_active),
                  "locked": sum(1 for u in users if u.locked_until and aware(u.locked_until) > now),
                  "must_change_password": sum(1 for u in users if u.must_change_password),
                  "with_2fa": sum(1 for u in users if u.totp_enabled),
                  "admins": len(admins), "admins_without_2fa": sum(1 for u in admins if not u.totp_enabled)},
        "sessions": {"active": len(sessions), "people": len({s.user_id for s in sessions})},
        "security": {"failed_logins_24h": sum(1 for l in logs if l.action in ("LOGIN_FAILED", "LOGIN_2FA_FAILED")),
                     "refused_24h": sum(1 for l in logs if l.result == "DENIED"),
                     "alerts": {"high": levels["high"], "medium": levels["medium"], "low": levels["low"]}},
        "fleet": {"machines": len(machines), "online": online, "offline": len(machines) - online,
                  "removal_pending": removing,
                  "outdated_agents": sum(1 for m in machines if is_outdated(m.agent_version, cfg["agent_min_version"])),
                  "agent_versions": [{"version": v, "count": c} for v, c in sorted(versions.items(), reverse=True)]},
        "system": {"retention_days": cfg["retention_days"], "agent_latest_version": _latest_agent_version(),
                   "agent_min_version": cfg["agent_min_version"], "agent_auto_update": cfg["agent_auto_update"],
                   "ai_enabled": cfg["ai_enabled"], "backup": _backup_status()},
    }
