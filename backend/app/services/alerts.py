"""Suspicious-activity alerts, worked out from the audit log. Nothing is stored: they are recomputed for the
requested window, so they always reflect the log as it stands."""
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import List

from sqlalchemy.orm import Session

from backend.app.models.entities import AuditLog, User, UserRole

FAILED_ACTIONS = ("LOGIN_FAILED", "LOGIN_BLOCKED_LOCKED", "LOGIN_RATE_LIMITED")
REMOVAL_ACTIONS = ("machine.delete", "machine.uninstall_requested")
DENIED_ACTIONS = ("MACHINE_ACCESS_DENIED", "ADMIN_IP_DENIED", "DANGEROUS_ACTION_CONFIRM_FAILED", "USER_GRANT")
BULK_REMOVAL_COUNT, BULK_REMOVAL_MINUTES = 3, 10


def _aware(dt):
    if dt is not None and dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def _alert(kind, severity, title, detail, count, last):
    return {"type": kind, "severity": severity, "title": title, "detail": detail, "count": count,
            "last_seen": last.isoformat() if last else None}


def compute_alerts(db: Session, hours: int = 24) -> List[dict]:
    now = datetime.now(timezone.utc)
    since = now - timedelta(hours=hours)
    rows = (db.query(AuditLog).filter(AuditLog.timestamp >= since).order_by(AuditLog.timestamp.desc())
            .limit(20000).all())
    alerts: List[dict] = []

    # 1 and 2: failed sign-ins, by address and by account
    by_ip, by_acct = defaultdict(list), defaultdict(list)
    for r in rows:
        if r.action in FAILED_ACTIONS:
            by_ip[r.ip_address or "?"].append(r)
            by_acct[(r.target or r.actor_email or "?").lower()].append(r)
    for ip, hits in by_ip.items():
        if len(hits) >= 10:
            accounts = {(h.target or "").lower() for h in hits}
            alerts.append(_alert("brute_force_ip", "high" if len(hits) >= 30 else "medium",
                                 f"{len(hits)} failed sign-ins from {ip}",
                                 f"Targeting {len(accounts)} account(s) in the last {hours} h.", len(hits),
                                 _aware(hits[0].timestamp)))
    locked = {u.email.lower() for u in db.query(User).all()
              if u.locked_until and _aware(u.locked_until) > now}
    for acct, hits in by_acct.items():
        if len(hits) >= 5:
            alerts.append(_alert("account_attack", "medium", f"{len(hits)} failed sign-ins against {acct}",
                                 "The account is locked right now." if acct in locked else "The account is not locked.",
                                 len(hits), _aware(hits[0].timestamp)))

    # 3: an administrator signing in from an address not seen for them in the previous 30 days
    admins = {u.email.lower() for u in db.query(User).filter(User.role == UserRole.ADMIN).all()}
    recent_ok = [r for r in rows if r.action == "LOGIN_SUCCESS" and (r.actor_email or "").lower() in admins]
    if recent_ok:
        history = defaultdict(set)
        for r in (db.query(AuditLog).filter(AuditLog.action == "LOGIN_SUCCESS", AuditLog.timestamp < since,
                                            AuditLog.timestamp >= since - timedelta(days=30)).all()):
            history[(r.actor_email or "").lower()].add(r.ip_address)
        reported = set()
        for r in recent_ok:
            who = r.actor_email.lower()
            if history.get(who) and r.ip_address not in history[who] and (who, r.ip_address) not in reported:
                reported.add((who, r.ip_address))
                alerts.append(_alert("admin_new_ip", "high", f"Administrator {who} signed in from a new address",
                                     f"{r.ip_address} has not been used by this account in the last 30 days.", 1,
                                     _aware(r.timestamp)))

    # 4: several machines removed in a few minutes by the same person
    removals = defaultdict(list)
    for r in rows:
        if r.action in REMOVAL_ACTIONS and r.result == "SUCCESS":
            removals[r.actor_email].append(_aware(r.timestamp))
    for who, times in removals.items():
        times.sort()
        for i in range(len(times)):
            window = [t for t in times[i:] if t - times[i] <= timedelta(minutes=BULK_REMOVAL_MINUTES)]
            if len(window) >= BULK_REMOVAL_COUNT:
                alerts.append(_alert("bulk_removal", "high", f"{len(window)} machines removed by {who} within "
                                     f"{BULK_REMOVAL_MINUTES} minutes", "Check that this was intended.", len(window),
                                     window[-1]))
                break

    # 5: repeated refusals for one person
    denied = defaultdict(list)
    for r in rows:
        if r.action in DENIED_ACTIONS and r.result in ("DENIED", "FAILED"):
            denied[r.actor_email].append(r)
    for who, hits in denied.items():
        if len(hits) >= 3:
            kinds = sorted({h.action for h in hits})
            alerts.append(_alert("access_denied", "medium", f"{len(hits)} refused actions by {who}",
                                 ", ".join(kinds), len(hits), _aware(hits[0].timestamp)))

    # 6: someone changed how the system is run
    changes = [r for r in rows if r.action == "SETTINGS_CHANGED"]
    if changes:
        alerts.append(_alert("settings_changed", "low", f"{len(changes)} settings change(s)",
                             f"Last by {changes[0].actor_email}: {changes[0].target}", len(changes),
                             _aware(changes[0].timestamp)))
    from backend.app.services.settings_store import get_setting
    if get_setting(db, "require_2fa_admin"):
        lacking = sorted(u.email for u in db.query(User).filter(User.role == UserRole.ADMIN, User.is_active.is_(True),
                                                                User.totp_enabled.is_(False)).all())
        if lacking:
            alerts.append(_alert("admin_no_2fa", "medium", f"{len(lacking)} administrator(s) have not set up two-factor sign-in",
                                 ", ".join(lacking[:5]), len(lacking), now))
    order = {"high": 0, "medium": 1, "low": 2}
    alerts.sort(key=lambda a: (order[a["severity"]], a["last_seen"] or ""), reverse=False)
    return alerts
