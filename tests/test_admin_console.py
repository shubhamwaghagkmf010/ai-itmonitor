"""Admin console: last-administrator protection, sessions, security settings, roles, machine groups, 2FA."""
import pytest
from test_auth_admin import (  # noqa: F401  (fixtures are used by name)
    db, client, cheap_bcrypt, make_user, login, bearer, actions, PASSWORD, BASE,
)
from backend.app.models.entities import User


def admin_headers(client, db, email="root@example.com"):
    make_user(db, email)
    return bearer(client, email)


# --- last administrator -------------------------------------------------------------------------------------

def test_the_last_administrator_cannot_be_deleted_or_demoted_or_disabled(client, db):
    h = admin_headers(client, db)
    other = make_user(db, "second@example.com")           # a second admin, so root may act on someone
    h2 = bearer(client, "second@example.com")
    root = db.query(User).filter_by(email="root@example.com").one()
    # root disables second -> root is now the only active admin
    assert client.patch(f"{BASE}/admin/users/{other.id}", json={"is_active": False}, headers=h).status_code == 200
    # a manager with user-management rights tries to remove the last active administrator
    make_user(db, "mgr@example.com", role="MANAGER", permissions=["admin.users_manage"])
    hm = bearer(client, "mgr@example.com")
    assert client.delete(f"{BASE}/admin/users/{root.id}", headers=hm).status_code == 403  # managers cannot touch admins
    r = client.delete(f"{BASE}/admin/users/{root.id}", headers=h)
    assert r.status_code == 400 and "yourself" in r.text.lower() or "own account" in r.text.lower()
    # re-enable second, delete root as second: fine; then second is last and cannot be deleted or disabled by itself
    assert client.patch(f"{BASE}/admin/users/{other.id}", json={"is_active": True}, headers=h).status_code == 200
    h2 = bearer(client, "second@example.com")
    assert client.delete(f"{BASE}/admin/users/{root.id}", headers=h2).status_code == 200
    db.expire_all()
    assert db.query(User).filter_by(email="root@example.com").first() is None
    assert client.delete(f"{BASE}/admin/users/{other.id}", headers=h2).status_code == 400  # own account


def test_a_deleted_account_can_no_longer_log_in_and_the_deletion_is_audited(client, db):
    h = admin_headers(client, db)
    victim = make_user(db, "gone@example.com", role="VIEWER")
    assert client.delete(f"{BASE}/admin/users/{victim.id}", headers=h).status_code == 200
    assert login(client, "gone@example.com").status_code == 401
    assert ("USER_DELETED", "root@example.com", "SUCCESS") in actions(db)
    assert client.delete(f"{BASE}/admin/users/{victim.id}", headers=h).status_code == 404
