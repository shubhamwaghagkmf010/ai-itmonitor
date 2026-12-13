"""Machine groups and who may see them."""
from typing import List, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import func
from sqlalchemy.orm import Session

from backend.app.api.deps import require_permission
from backend.app.api.endpoints.admin import _audit, _deny
from backend.app.api.endpoints.admin_roles import role_exists
from backend.app.core.database import get_db
from backend.app.models.entities import GroupAccess, Machine, MachineGroup, MachineGroupMember, User, UserRole
from backend.app.services.machine_access import accessible_machine_ids, is_restricted

router = APIRouter()


class GroupBody(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    description: Optional[str] = Field(default="", max_length=255)
    machine_ids: Optional[List[int]] = Field(default=None, max_length=2000)


class GroupUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=1, max_length=100)
    description: Optional[str] = Field(default=None, max_length=255)
    machine_ids: Optional[List[int]] = Field(default=None, max_length=2000)


class Rule(BaseModel):
    subject_type: Literal["user", "role"]
    subject: str = Field(min_length=1, max_length=255)
    can_wake: bool = True
    can_kill: bool = True
    can_remove: bool = True


class AccessBody(BaseModel):
    rules: List[Rule] = Field(max_length=200)


def _admin_only(db, request, user, action, target):
    if user.role != UserRole.ADMIN:
        _deny(db, request, user, action, target, "Only an administrator can change machine groups.")


def _check_machines(db: Session, ids: List[int]) -> List[int]:
    ids = sorted(set(ids))
    found = {m for (m,) in db.query(Machine.id).filter(Machine.id.in_(ids or [0])).all()}
    if set(ids) - found:
        raise HTTPException(status_code=422, detail="One or more machines do not exist.")
    return ids


def _view(db: Session, g: MachineGroup) -> dict:
    return {"id": g.id, "name": g.name, "description": g.description or "",
            "machine_ids": sorted(m.machine_id for m in g.members),
            "access": [{"subject_type": a.subject_type, "subject": a.subject, "can_wake": a.can_wake,
                        "can_kill": a.can_kill, "can_remove": a.can_remove} for a in g.access]}


@router.get("/groups")
def list_groups(db: Session = Depends(get_db), current_user: User = Depends(require_permission("admin.users_manage"))):
    machines = [{"id": m.id, "hostname": m.hostname} for m in db.query(Machine).order_by(Machine.hostname).all()]
    return {"groups": [_view(db, g) for g in db.query(MachineGroup).order_by(MachineGroup.name).all()],
            "machines": machines}


@router.post("/groups", status_code=201)
def create_group(body: GroupBody, request: Request, db: Session = Depends(get_db),
                 current_user: User = Depends(require_permission("admin.users_manage"))):
    name = body.name.strip()
    _admin_only(db, request, current_user, "GROUP_CREATED", name)
    if db.query(MachineGroup.id).filter(func.lower(MachineGroup.name) == name.lower()).first():
        raise HTTPException(status_code=400, detail=f"Group '{name}' already exists")
    ids = _check_machines(db, body.machine_ids or [])
    g = MachineGroup(name=name, description=(body.description or "").strip())
    db.add(g)
    db.flush()
    for mid in ids:
        db.add(MachineGroupMember(group_id=g.id, machine_id=mid))
    db.commit()
    _audit(db, request, current_user, "GROUP_CREATED", name, details={"machines": len(ids)})
    return {"status": "success", "id": g.id}


@router.put("/groups/{group_id}")
def update_group(group_id: int, body: GroupUpdate, request: Request, db: Session = Depends(get_db),
                 current_user: User = Depends(require_permission("admin.users_manage"))):
    g = db.get(MachineGroup, group_id)
    _admin_only(db, request, current_user, "GROUP_UPDATED", g.name if g else str(group_id))
    if g is None:
        raise HTTPException(status_code=404, detail="Group not found")
    if body.name is not None and body.name.strip().lower() != g.name.lower():
        if db.query(MachineGroup.id).filter(func.lower(MachineGroup.name) == body.name.strip().lower()).first():
            raise HTTPException(status_code=400, detail="A group with that name already exists")
        g.name = body.name.strip()
    if body.description is not None:
        g.description = body.description.strip()
    if body.machine_ids is not None:
        ids = _check_machines(db, body.machine_ids)
        db.query(MachineGroupMember).filter(MachineGroupMember.group_id == g.id).delete(synchronize_session=False)
        db.expire(g, ["members"])
        for mid in ids:
            db.add(MachineGroupMember(group_id=g.id, machine_id=mid))
    db.commit()
    _audit(db, request, current_user, "GROUP_UPDATED", g.name,
           details={"machines": len(body.machine_ids) if body.machine_ids is not None else "unchanged"})
    return {"status": "success"}


@router.delete("/groups/{group_id}")
def delete_group(group_id: int, request: Request, db: Session = Depends(get_db),
                 current_user: User = Depends(require_permission("admin.users_manage"))):
    g = db.get(MachineGroup, group_id)
    _admin_only(db, request, current_user, "GROUP_DELETED", g.name if g else str(group_id))
    if g is None:
        raise HTTPException(status_code=404, detail="Group not found")
    name = g.name
    db.delete(g)
    db.commit()
    _audit(db, request, current_user, "GROUP_DELETED", name)
    return {"status": "success"}


@router.put("/groups/{group_id}/access")
def set_group_access(group_id: int, body: AccessBody, request: Request, db: Session = Depends(get_db),
                     current_user: User = Depends(require_permission("admin.users_manage"))):
    g = db.get(MachineGroup, group_id)
    _admin_only(db, request, current_user, "GROUP_ACCESS_CHANGED", g.name if g else str(group_id))
    if g is None:
        raise HTTPException(status_code=404, detail="Group not found")
    seen = set()
    clean = []
    for r in body.rules:
        subject = r.subject.strip().lower() if r.subject_type == "user" else r.subject.strip().upper()
        if r.subject_type == "user":
            if not db.query(User.id).filter(func.lower(User.email) == subject).first():
                raise HTTPException(status_code=422, detail=f"No user '{subject[:60]}'")
        elif not role_exists(db, subject):
            raise HTTPException(status_code=422, detail=f"No role '{subject[:40]}'")
        if (r.subject_type, subject) in seen:
            raise HTTPException(status_code=422, detail=f"'{subject[:60]}' is listed twice")
        seen.add((r.subject_type, subject))
        clean.append((r.subject_type, subject, r))
    db.query(GroupAccess).filter(GroupAccess.group_id == g.id).delete(synchronize_session=False)
    db.expire(g, ["access"])
    for st, subject, r in clean:
        db.add(GroupAccess(group_id=g.id, subject_type=st, subject=subject, can_wake=r.can_wake,
                           can_kill=r.can_kill, can_remove=r.can_remove))
    db.commit()
    _audit(db, request, current_user, "GROUP_ACCESS_CHANGED", g.name,
           details={"rules": [f"{st}:{s}" for st, s, _ in clean]})
    return {"status": "success"}


@router.get("/users/{user_id}/machine-access")
def machine_access_preview(user_id: int, db: Session = Depends(get_db),
                           current_user: User = Depends(require_permission("admin.users_manage"))):
    """What this person can see and do, so an administrator can check a rule before relying on it."""
    u = db.get(User, user_id)
    if u is None:
        raise HTTPException(status_code=404, detail="User not found")
    out = {"restricted": is_restricted(db, u), "machines": []}
    view = accessible_machine_ids(db, u, "view")
    ids_by = {a: accessible_machine_ids(db, u, a) for a in ("wake", "kill", "remove")}
    for m in db.query(Machine).order_by(Machine.hostname).all():
        if view is None or m.id in view:
            out["machines"].append({"id": m.id, "hostname": m.hostname,
                                    **{a: (ids is None or m.id in ids) for a, ids in ids_by.items()}})
    return out
