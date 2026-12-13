"""Which machines a person may see and act on.

Administrators always see everything. For anyone else: when no group has been shared with them (by name or
through their role) nothing is restricted, exactly as before groups existed. As soon as at least one group is
shared with them, they see only the machines in those groups, and each share says whether they may wake,
kill processes on, or remove those machines."""
from typing import Optional, Set

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from backend.app.api.deps import get_current_user, record_audit_event
from backend.app.core import netutil
from backend.app.core.database import get_db
from backend.app.models.entities import GroupAccess, MachineGroupMember, User, UserRole

ACTIONS = ("view", "wake", "kill", "remove")


def _rules(db: Session, user: User):
    return db.query(GroupAccess).filter(
        ((GroupAccess.subject_type == "user") & (GroupAccess.subject == (user.email or "").lower())) |
        ((GroupAccess.subject_type == "role") & (GroupAccess.subject == user.role))
    ).all()


def accessible_machine_ids(db: Session, user: User, action: str = "view") -> Optional[Set[int]]:
    """None means every machine; otherwise the set of machine ids this person may use for the action."""
    if user.role == UserRole.ADMIN:
        return None
    rules = _rules(db, user)
    if not rules:
        return None
    groups = {r.group_id for r in rules if action == "view" or getattr(r, "can_" + action, False)}
    if not groups:
        return set()
    return {m for (m,) in db.query(MachineGroupMember.machine_id).filter(MachineGroupMember.group_id.in_(groups)).all()}


def is_restricted(db: Session, user: User) -> bool:
    return user.role != UserRole.ADMIN and bool(_rules(db, user))


def ensure_machine_access(db: Session, user: User, machine_id: Optional[int], action: str = "view",
                          request: Optional[Request] = None) -> None:
    ids = accessible_machine_ids(db, user, action)
    if ids is None or (machine_id is not None and machine_id in ids):
        return
    record_audit_event(db, actor_email=user.email, action="MACHINE_ACCESS_DENIED", target=str(machine_id),
                       result="DENIED", ip_address=(netutil.client_ip(request) if request is not None else None),
                       details={"action": action})
    raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                        detail="You do not have access to this machine.")


def machine_guard(action: str):
    """A route dependency for paths that contain {machine_id}."""
    def _guard(machine_id: int, request: Request, db: Session = Depends(get_db),
               user: User = Depends(get_current_user)) -> None:
        ensure_machine_access(db, user, machine_id, action, request)
    return _guard
