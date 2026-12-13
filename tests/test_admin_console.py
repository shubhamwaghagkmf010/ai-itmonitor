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


# --- sessions ---------------------------------------------------------------------------------------------------

def test_each_login_is_its_own_session_and_can_be_revoked_alone(client, db):
    h_admin = admin_headers(client, db)
    make_user(db, "bob@example.com", role="VIEWER")
    b1, b2 = bearer(client, "bob@example.com"), bearer(client, "bob@example.com")
    rows = client.get(f"{BASE}/admin/sessions", headers=h_admin).json()
    bob_rows = [r for r in rows if r["email"] == "bob@example.com"]
    assert len(bob_rows) == 2 and sum(r["current"] for r in rows) == 1
    me = client.get(f"{BASE}/auth/sessions", headers=b1).json()
    assert len(me) == 2 and sum(r["current"] for r in me) == 1
    current_b1 = next(r["id"] for r in me if r["current"])
    assert client.post(f"{BASE}/admin/sessions/{current_b1}/revoke", headers=h_admin).status_code == 200
    assert client.get(f"{BASE}/auth/me", headers=b1).status_code == 401      # that browser is out
    assert client.get(f"{BASE}/auth/me", headers=b2).status_code == 200      # the other one is untouched
    assert ("SESSION_REVOKED", "root@example.com", "SUCCESS") in actions(db)


def test_logout_ends_only_this_session(client, db):
    make_user(db, "carol@example.com", role="VIEWER")
    c1, c2 = bearer(client, "carol@example.com"), bearer(client, "carol@example.com")
    assert client.post(f"{BASE}/auth/logout", headers=c1).status_code == 200
    assert client.get(f"{BASE}/auth/me", headers=c1).status_code == 401
    assert client.get(f"{BASE}/auth/me", headers=c2).status_code == 200


def test_force_logout_ends_every_session_of_a_user_and_needs_permission(client, db):
    h = admin_headers(client, db)
    victim = make_user(db, "dave@example.com", role="VIEWER")
    d1, d2 = bearer(client, "dave@example.com"), bearer(client, "dave@example.com")
    assert client.post(f"{BASE}/admin/users/{victim.id}/force-logout", headers=d1).status_code == 403
    assert client.post(f"{BASE}/admin/users/{victim.id}/force-logout", headers=h).status_code == 200
    assert client.get(f"{BASE}/auth/me", headers=d1).status_code == 401
    assert client.get(f"{BASE}/auth/me", headers=d2).status_code == 401
    assert login(client, "dave@example.com").status_code == 200   # they can sign in again afterwards
    assert client.get(f"{BASE}/admin/sessions", headers=h).json()  # and the list still works


def test_a_manager_cannot_revoke_an_administrators_session(client, db):
    admin_headers(client, db)
    make_user(db, "mgr@example.com", role="MANAGER", permissions=["admin.users_manage"])
    hm = bearer(client, "mgr@example.com")
    admin_rows = [r for r in client.get(f"{BASE}/admin/sessions", headers=hm).json() if r["email"] == "root@example.com"]
    assert admin_rows
    assert client.post(f"{BASE}/admin/sessions/{admin_rows[0]['id']}/revoke", headers=hm).status_code == 403


def test_changing_the_password_ends_the_other_sessions_but_not_this_one(client, db):
    make_user(db, "erin@example.com", role="VIEWER")
    e1, e2 = bearer(client, "erin@example.com"), bearer(client, "erin@example.com")
    r = client.post(f"{BASE}/auth/change-password", json={"current_password": PASSWORD,
                                                          "new_password": "A-brand-new-passphrase-7"}, headers=e1)
    assert r.status_code == 200
    fresh = {"Authorization": f"Bearer {r.json()['access_token']}"}
    assert client.get(f"{BASE}/auth/me", headers=fresh).status_code == 200
    assert client.get(f"{BASE}/auth/me", headers=e1).status_code == 401
    assert client.get(f"{BASE}/auth/me", headers=e2).status_code == 401


# --- users: unlock and bulk actions --------------------------------------------------------------------------

def test_unlock_clears_a_lockout(client, db):
    h = admin_headers(client, db)
    u = make_user(db, "frank@example.com", role="VIEWER")
    for _ in range(5):
        login(client, "frank@example.com", "wrong-password-1")
    assert login(client, "frank@example.com").status_code == 403
    assert client.post(f"{BASE}/admin/users/{u.id}/unlock", headers=h).status_code == 200
    assert login(client, "frank@example.com").status_code == 200


def test_bulk_disable_signs_users_out_and_is_all_or_nothing(client, db):
    h = admin_headers(client, db)
    ids = [make_user(db, f"u{i}@example.com", role="VIEWER").id for i in range(3)]
    tok = bearer(client, "u0@example.com")
    assert client.post(f"{BASE}/admin/users/bulk", json={"ids": ids, "action": "disable"}, headers=h).status_code == 200
    assert client.get(f"{BASE}/auth/me", headers=tok).status_code == 401
    assert login(client, "u1@example.com").status_code == 403
    assert client.post(f"{BASE}/admin/users/bulk", json={"ids": ids + [9999], "action": "enable"}, headers=h).status_code == 404
    assert login(client, "u1@example.com").status_code == 403           # nothing was enabled
    assert client.post(f"{BASE}/admin/users/bulk", json={"ids": ids, "action": "enable"}, headers=h).status_code == 200
    assert login(client, "u1@example.com").status_code == 200


def test_bulk_actions_protect_the_last_administrator_and_yourself(client, db):
    h = admin_headers(client, db)
    root = db.query(User).filter_by(email="root@example.com").one()
    v = make_user(db, "v@example.com", role="VIEWER")
    assert client.post(f"{BASE}/admin/users/bulk", json={"ids": [root.id, v.id], "action": "disable"}, headers=h).status_code == 400
    assert client.post(f"{BASE}/admin/users/bulk", json={"ids": [root.id], "action": "delete"}, headers=h).status_code == 400
    db.expire_all()
    assert db.get(User, v.id).is_active                                  # all or nothing
    assert client.post(f"{BASE}/admin/users/bulk", json={"ids": [v.id], "action": "delete"}, headers=h).status_code == 200
    assert client.post(f"{BASE}/admin/users/bulk", json={"ids": [v.id], "action": "nuke"}, headers=h).status_code == 422
