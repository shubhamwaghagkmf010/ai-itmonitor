"""Roles and the permission matrix. The four built-in roles live in code and are read-only; an administrator
can create more roles, clone an existing one as a starting point, and change them later."""
import re
from typing import Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.app.api.deps import require_permission
from backend.app.api.endpoints.admin import ALL_PERMISSIONS, ALL_WIDGETS, VALID_ROLES, _audit, _deny
from backend.app.core.database import get_db
from backend.app.models.entities import DEFAULT_PERMISSIONS, DEFAULT_WIDGETS, RoleDefinition, User, UserRole

router = APIRouter()

BUILTIN = ("ADMIN", "MANAGER", "OPERATOR", "VIEWER")
NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,29}$")

# What each permission lets a person do, in words an administrator can read, grouped for the matrix.
PERMISSION_INFO: Dict[str, tuple] = {
    "dashboard.view": ("Monitoring", "Open the dashboard"),
    "telemetry.view": ("Monitoring", "See machine metrics and history"),
    "processes.view": ("Monitoring", "See running processes"),
    "processes.kill": ("Remote actions", "Kill a process on a machine"),
    "remote_ops.execute": ("Remote actions", "Run remote actions on a machine"),
    "incidents.view": ("Incidents", "See incidents"),
    "incidents.resolve": ("Incidents", "Resolve incidents"),
    "incidents.analyze": ("Incidents", "Run AI analysis on incidents"),
    "incidents.export": ("Incidents", "Export incident reports"),
    "ai_chat.use": ("Incidents", "Use the AI assistant"),
    "wol.view": ("Wake-on-LAN", "See wake status"),
    "wol.execute": ("Wake-on-LAN", "Wake a machine"),
    "wol.manage": ("Wake-on-LAN", "Change wake settings and relays"),
    "agents.manage": ("Fleet", "Remove machines, push agent updates, edit MAC"),
    "assets.view": ("Fleet", "See the asset register"),
    "assets.manage": ("Fleet", "Edit the asset register"),
    "network.manage": ("Fleet", "Scan and manage network devices"),
    "admin.users_manage": ("Administration", "Manage users, sessions, roles, groups and settings"),
    "admin.audit_view": ("Administration", "Read the audit log"),
}


class RoleBody(BaseModel):
    name: str = Field(max_length=30)
    description: Optional[str] = Field(default="", max_length=255)
    permissions: Optional[List[str]] = Field(default=None, max_length=100)
    widgets: Optional[Dict[str, bool]] = None
    clone_from: Optional[str] = Field(default=None, max_length=50)


class RoleUpdate(BaseModel):
    description: Optional[str] = Field(default=None, max_length=255)
    permissions: Optional[List[str]] = Field(default=None, max_length=100)
    widgets: Optional[Dict[str, bool]] = None


def _admin_only(db, request, user, action, target):
    if user.role != UserRole.ADMIN:
        _deny(db, request, user, action, target, "Only an administrator can change roles.")


def _validate(perms, widgets):
    bad = sorted(set(perms or []) - ALL_PERMISSIONS)
    if bad:
        raise HTTPException(status_code=422, detail=f"Unknown permission(s): {', '.join(p[:40] for p in bad[:5])}")
    badw = sorted(set(widgets or {}) - ALL_WIDGETS)
    if badw:
        raise HTTPException(status_code=422, detail=f"Unknown widget(s): {', '.join(w[:40] for w in badw[:5])}")


def _counts(db) -> Dict[str, int]:
    out: Dict[str, int] = {}
    for (role,) in db.query(User.role).all():
        out[role] = out.get(role, 0) + 1
    return out


def role_defaults(db: Session, role: str):
    """(permissions, widgets) a user gets when given this role; custom roles are looked up in the database."""
    if role in DEFAULT_PERMISSIONS:
        return list(DEFAULT_PERMISSIONS[role]), dict(DEFAULT_WIDGETS.get(role, {}))
    row = db.query(RoleDefinition).filter(RoleDefinition.name == role).first()
    if row:
        return list(row.permissions or []), dict(row.widgets or {})
    return [], {}


def role_exists(db: Session, role: str) -> bool:
    return role in VALID_ROLES or db.query(RoleDefinition.id).filter(RoleDefinition.name == role).first() is not None


@router.get("/roles")
def list_roles(db: Session = Depends(get_db), current_user: User = Depends(require_permission("admin.users_manage"))):
    counts = _counts(db)
    roles = [{"name": r, "builtin": True, "description": "Built-in role", "permissions": DEFAULT_PERMISSIONS[r],
              "widgets": DEFAULT_WIDGETS.get(r, {}), "users": counts.get(r, 0)} for r in BUILTIN]
    for row in db.query(RoleDefinition).order_by(RoleDefinition.name).all():
        roles.append({"name": row.name, "builtin": False, "description": row.description or "",
                      "permissions": row.permissions or [], "widgets": row.widgets or {}, "users": counts.get(row.name, 0)})
    return {"roles": roles,
            "permissions": [{"key": k, "group": v[0], "description": v[1]} for k, v in PERMISSION_INFO.items()],
            "widgets": sorted(ALL_WIDGETS)}


@router.post("/roles", status_code=201)
def create_role(body: RoleBody, request: Request, db: Session = Depends(get_db),
                current_user: User = Depends(require_permission("admin.users_manage"))):
    name = body.name.strip().upper().replace(" ", "_")
    _admin_only(db, request, current_user, "ROLE_CREATED", name)
    if not NAME_RE.match(name) or name in VALID_ROLES:
        raise HTTPException(status_code=422, detail="Use 2-30 letters, digits or underscores, starting with a letter, "
                                                    "and not the name of a built-in role.")
    if db.query(RoleDefinition.id).filter(RoleDefinition.name == name).first():
        raise HTTPException(status_code=400, detail=f"Role '{name}' already exists")
    perms, widgets = body.permissions, body.widgets
    if body.clone_from:
        src = body.clone_from.upper()
        if not role_exists(db, src):
            raise HTTPException(status_code=404, detail="The role to copy from does not exist")
        sp, sw = role_defaults(db, src)
        perms = sp if perms is None else perms
        widgets = sw if widgets is None else widgets
    _validate(perms, widgets)
    db.add(RoleDefinition(name=name, description=(body.description or "").strip(), permissions=sorted(set(perms or [])),
                          widgets=widgets or {}, created_by=current_user.email))
    db.commit()
    _audit(db, request, current_user, "ROLE_CREATED", name, details={"permissions": sorted(set(perms or []))})
    return {"status": "success", "name": name}


@router.put("/roles/{name}")
def update_role(name: str, body: RoleUpdate, request: Request, db: Session = Depends(get_db),
                current_user: User = Depends(require_permission("admin.users_manage"))):
    name = name.upper()
    _admin_only(db, request, current_user, "ROLE_UPDATED", name)
    if name in VALID_ROLES:
        raise HTTPException(status_code=400, detail="Built-in roles cannot be edited; create a role from a copy instead.")
    row = db.query(RoleDefinition).filter(RoleDefinition.name == name).first()
    if row is None:
        raise HTTPException(status_code=404, detail="Role not found")
    _validate(body.permissions, body.widgets)
    before = set(row.permissions or [])
    if body.description is not None:
        row.description = body.description.strip()
    if body.permissions is not None:
        row.permissions = sorted(set(body.permissions))
    if body.widgets is not None:
        row.widgets = body.widgets
    # People holding the role get the change at once; that is what editing a role means.
    users = db.query(User).filter(User.role == name).all()
    for u in users:
        u.permissions = list(row.permissions or [])
        u.widget_permissions = dict(row.widgets or {})
        if body.permissions is not None and set(body.permissions) != before:
            u.token_version = (u.token_version or 0) + 1  # their sessions carry the old rights: sign them in again
    db.commit()
    after = set(row.permissions or [])
    _audit(db, request, current_user, "ROLE_UPDATED", name,
           details={"added": sorted(after - before), "removed": sorted(before - after), "users_affected": len(users)})
    return {"status": "success", "users_affected": len(users)}


@router.delete("/roles/{name}")
def delete_role(name: str, request: Request, db: Session = Depends(get_db),
                current_user: User = Depends(require_permission("admin.users_manage"))):
    name = name.upper()
    _admin_only(db, request, current_user, "ROLE_DELETED", name)
    if name in VALID_ROLES:
        raise HTTPException(status_code=400, detail="Built-in roles cannot be deleted.")
    row = db.query(RoleDefinition).filter(RoleDefinition.name == name).first()
    if row is None:
        raise HTTPException(status_code=404, detail="Role not found")
    n = db.query(User).filter(User.role == name).count()
    if n:
        raise HTTPException(status_code=400, detail=f"{n} user(s) still have this role; move them to another role first.")
    db.delete(row)
    db.commit()
    _audit(db, request, current_user, "ROLE_DELETED", name)
    return {"status": "success"}
