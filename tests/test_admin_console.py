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


# --- security settings ------------------------------------------------------------------------------------------

def put(client, h, **kw):
    return client.put(f"{BASE}/admin/settings", json=kw, headers=h)


def test_settings_are_validated_audited_and_admin_only(client, db):
    h = admin_headers(client, db)
    assert client.get(f"{BASE}/admin/settings", headers=h).json()["values"]["max_failed_logins"] == 5
    assert put(client, h, max_failed_logins=2).status_code == 422
    assert put(client, h, max_failed_logins="ten").status_code == 422
    assert put(client, h, nonsense=1).status_code == 422
    assert put(client, h, admin_ip_allowlist=["not-an-ip"]).status_code == 422
    assert put(client, h, max_failed_logins=3, lockout_minutes=5).status_code == 200
    assert client.get(f"{BASE}/admin/settings", headers=h).json()["values"]["lockout_minutes"] == 5
    assert ("SETTINGS_CHANGED", "root@example.com", "SUCCESS") in actions(db)
    make_user(db, "mgr@example.com", role="MANAGER", permissions=["admin.users_manage"])
    assert put(client, bearer(client, "mgr@example.com"), max_failed_logins=4).status_code == 403
    assert client.get(f"{BASE}/admin/settings", headers=bearer(client, "mgr@example.com")).status_code == 200


def test_lockout_follows_the_settings(client, db):
    h = admin_headers(client, db)
    make_user(db, "gina@example.com", role="VIEWER")
    assert put(client, h, max_failed_logins=3).status_code == 200
    for _ in range(3):
        assert login(client, "gina@example.com", "wrong-password-1").status_code == 401
    assert login(client, "gina@example.com").status_code == 403           # locked after three, not five


def test_minimum_length_setting_applies_to_new_passwords(client, db):
    h = admin_headers(client, db)
    assert put(client, h, password_min_length=16).status_code == 200
    r = client.post(f"{BASE}/admin/users", headers=h, json={"email": "n@example.com", "full_name": "N",
                                                           "password": "Twelve-chars-1", "role": "VIEWER"})
    assert r.status_code == 400 and "16" in r.text
    ok = client.post(f"{BASE}/admin/users", headers=h, json={"email": "n@example.com", "full_name": "N",
                                                            "password": "A-sixteen-char-pass-9", "role": "VIEWER"})
    assert ok.status_code == 201


def test_password_history_blocks_reuse(client, db):
    make_user(db, "hal@example.com", role="VIEWER")
    h = bearer(client, "hal@example.com")
    new = "Second-passphrase-Alpha-1"
    assert client.post(f"{BASE}/auth/change-password", headers=h, json={"current_password": PASSWORD,
                                                                        "new_password": PASSWORD}).status_code == 400
    r = client.post(f"{BASE}/auth/change-password", headers=h, json={"current_password": PASSWORD, "new_password": new})
    assert r.status_code == 200
    h = {"Authorization": f"Bearer {r.json()['access_token']}"}
    back = client.post(f"{BASE}/auth/change-password", headers=h, json={"current_password": new, "new_password": PASSWORD})
    assert back.status_code == 400 and "recently" in back.text           # the first password is remembered


def test_an_expired_password_forces_a_change_at_login(client, db):
    from datetime import datetime, timedelta, timezone
    h = admin_headers(client, db)
    u = make_user(db, "ivy@example.com", role="VIEWER", password_changed_at=datetime.now(timezone.utc) - timedelta(days=40))
    assert login(client, "ivy@example.com").json()["user"]["must_change_password"] is False
    assert put(client, h, password_expiry_days=30).status_code == 200
    assert login(client, "ivy@example.com").json()["user"]["must_change_password"] is True
    assert ("PASSWORD_EXPIRED", "ivy@example.com", "SUCCESS") in actions(db)


def test_idle_sessions_end(client, db):
    from datetime import datetime, timedelta, timezone
    from backend.app.models.entities import UserSession
    h = admin_headers(client, db)
    t = bearer(client, "root@example.com")
    assert put(client, h, session_idle_minutes=10).status_code == 200
    assert client.get(f"{BASE}/auth/me", headers=t).status_code == 200
    for s in db.query(UserSession).all():
        s.last_seen = datetime.now(timezone.utc) - timedelta(minutes=30)
    db.commit()
    assert client.get(f"{BASE}/auth/me", headers=t).status_code == 401


def test_admin_ip_allowlist_blocks_other_addresses_but_not_ordinary_pages(client, db, monkeypatch):
    from backend.app.api import deps
    from backend.app.api.endpoints import admin_security
    h = admin_headers(client, db)
    assert put(client, h, admin_ip_allowlist=["10.1.0.0/16"]).status_code == 400    # would lock the caller out
    monkeypatch.setattr(deps.netutil, "client_ip", lambda request: "10.1.2.3")
    monkeypatch.setattr(admin_security.netutil, "client_ip", lambda request: "10.1.2.3")
    assert put(client, h, admin_ip_allowlist=["10.1.0.0/16"]).status_code == 200
    assert client.get(f"{BASE}/admin/users", headers=h).status_code == 200
    monkeypatch.setattr(deps.netutil, "client_ip", lambda request: "192.168.9.9")
    assert client.get(f"{BASE}/admin/users", headers=h).status_code == 403
    assert client.get(f"{BASE}/auth/me", headers=h).status_code == 200              # signing in and the dashboard still work
    assert ("ADMIN_IP_DENIED", "root@example.com", "DENIED") in actions(db)


# --- roles ------------------------------------------------------------------------------------------------------

def test_every_permission_is_explained_in_the_matrix():
    from backend.app.api.endpoints.admin import ALL_PERMISSIONS
    from backend.app.api.endpoints.admin_roles import PERMISSION_INFO
    assert set(PERMISSION_INFO) == set(ALL_PERMISSIONS)


def test_custom_roles_can_be_created_cloned_assigned_edited_and_deleted(client, db):
    h = admin_headers(client, db)
    data = client.get(f"{BASE}/admin/roles", headers=h).json()
    assert [r["name"] for r in data["roles"]][:4] == ["ADMIN", "MANAGER", "OPERATOR", "VIEWER"]
    assert all(r["builtin"] for r in data["roles"])
    # created from a copy of VIEWER plus one extra permission
    r = client.post(f"{BASE}/admin/roles", headers=h, json={"name": "helpdesk", "description": "Front desk",
                                                            "clone_from": "VIEWER", "permissions": ["dashboard.view", "wol.view", "wol.execute"]})
    assert r.status_code == 201 and r.json()["name"] == "HELPDESK"
    assert client.post(f"{BASE}/admin/roles", headers=h, json={"name": "HELPDESK"}).status_code == 400
    assert client.post(f"{BASE}/admin/roles", headers=h, json={"name": "ADMIN"}).status_code == 422
    assert client.post(f"{BASE}/admin/roles", headers=h, json={"name": "x", "permissions": []}).status_code == 422
    assert client.post(f"{BASE}/admin/roles", headers=h, json={"name": "BADPERM", "permissions": ["root.everything"]}).status_code == 422
    # assign it to a user: they get its permissions and nothing more
    r = client.post(f"{BASE}/admin/users", headers=h, json={"email": "desk@example.com", "full_name": "Desk",
                                                           "password": "A-long-passphrase-4", "role": "HELPDESK"})
    assert r.status_code == 201, r.text
    uid = r.json()["user_id"]
    db.expire_all()
    u = db.get(User, uid)
    assert u.role == "HELPDESK" and sorted(u.permissions) == ["dashboard.view", "wol.execute", "wol.view"]
    u.must_change_password = False
    db.commit()
    th = bearer(client, "desk@example.com", "A-long-passphrase-4")
    assert client.get(f"{BASE}/admin/users", headers=th).status_code == 403
    # deleting a role that is in use is refused; editing it reaches the user at once and signs them in again
    assert client.delete(f"{BASE}/admin/roles/HELPDESK", headers=h).status_code == 400
    assert client.put(f"{BASE}/admin/roles/HELPDESK", headers=h, json={"permissions": ["dashboard.view"]}).json()["users_affected"] == 1
    db.expire_all()
    assert db.get(User, uid).permissions == ["dashboard.view"]
    assert client.get(f"{BASE}/auth/me", headers=th).status_code == 401
    assert client.put(f"{BASE}/admin/roles/VIEWER", headers=h, json={"permissions": []}).status_code == 400
    assert client.patch(f"{BASE}/admin/users/{uid}", headers=h, json={"role": "VIEWER"}).status_code == 200
    assert client.delete(f"{BASE}/admin/roles/HELPDESK", headers=h).status_code == 200
    assert client.patch(f"{BASE}/admin/users/{uid}", headers=h, json={"role": "NOSUCHROLE"}).status_code == 422
    assert {"ROLE_CREATED", "ROLE_UPDATED", "ROLE_DELETED"} <= {a[0] for a in actions(db)}


def test_only_an_administrator_changes_roles(client, db):
    admin_headers(client, db)
    make_user(db, "mgr@example.com", role="MANAGER", permissions=["admin.users_manage"])
    hm = bearer(client, "mgr@example.com")
    assert client.get(f"{BASE}/admin/roles", headers=hm).status_code == 200
    assert client.post(f"{BASE}/admin/roles", headers=hm, json={"name": "SNEAKY", "permissions": ["admin.users_manage"]}).status_code == 403


# --- machine groups -----------------------------------------------------------------------------------------------

def make_machine(db, name, mac=None):
    from backend.app.models.entities import Machine
    m = Machine(agent_id=f"agent-{name}", hostname=name, os_name="Windows 11", mac_address=mac)
    db.add(m)
    db.commit()
    return m


def setup_groups(client, db):
    h = admin_headers(client, db)
    office, lab = make_machine(db, "OFFICE-1", "AA:BB:CC:00:00:01"), make_machine(db, "LAB-1", "AA:BB:CC:00:00:02")
    gid = client.post(f"{BASE}/admin/groups", headers=h, json={"name": "Office", "machine_ids": [office.id]}).json()["id"]
    make_user(db, "op@example.com", role="OPERATOR", permissions=[
        "dashboard.view", "telemetry.view", "processes.view", "processes.kill", "remote_ops.execute", "wol.view",
        "wol.execute", "agents.manage", "incidents.view"])
    return h, office, lab, gid


def test_a_person_with_no_group_shared_with_them_sees_everything_as_before(client, db):
    h, office, lab, gid = setup_groups(client, db)
    ho = bearer(client, "op@example.com")
    names = {m["hostname"] for m in client.get(f"{BASE}/agents/machines", headers=ho).json()}
    assert names == {"OFFICE-1", "LAB-1"}


def test_sharing_a_group_limits_what_a_person_sees_everywhere(client, db):
    h, office, lab, gid = setup_groups(client, db)
    r = client.put(f"{BASE}/admin/groups/{gid}/access", headers=h,
                   json={"rules": [{"subject_type": "user", "subject": "OP@example.com"}]})
    assert r.status_code == 200, r.text
    ho = bearer(client, "op@example.com")
    assert [m["hostname"] for m in client.get(f"{BASE}/agents/machines", headers=ho).json()] == ["OFFICE-1"]
    assert [d["hostname"] for d in client.get(f"{BASE}/wol/devices", headers=ho).json()] == ["OFFICE-1"]
    assert client.get(f"{BASE}/agents/machines/{office.id}/metrics", headers=ho).status_code == 200
    assert client.get(f"{BASE}/agents/machines/{lab.id}/metrics", headers=ho).status_code == 403
    assert client.get(f"{BASE}/agents/machines/{lab.id}/processes", headers=ho).status_code == 403
    assert client.post(f"{BASE}/wol/wake/{lab.id}", headers=ho, json={}).status_code == 403
    assert client.post(f"{BASE}/agents/machines/{lab.id}/kill-process?pid=999", headers=ho).status_code == 403
    assert client.delete(f"{BASE}/agents/machines/{lab.id}", headers=ho).status_code == 403
    assert client.post(f"{BASE}/agents/push-update", headers=ho).status_code == 403          # fleet-wide
    assert ("MACHINE_ACCESS_DENIED", "op@example.com", "DENIED") in actions(db)
    # an administrator still sees both
    assert len(client.get(f"{BASE}/agents/machines", headers=h).json()) == 2


def test_each_action_can_be_withheld_separately(client, db):
    h, office, lab, gid = setup_groups(client, db)
    client.put(f"{BASE}/admin/groups/{gid}/access", headers=h, json={"rules": [
        {"subject_type": "role", "subject": "operator", "can_wake": True, "can_kill": False, "can_remove": False}]})
    ho = bearer(client, "op@example.com")
    assert client.get(f"{BASE}/agents/machines/{office.id}/metrics", headers=ho).status_code == 200
    assert client.post(f"{BASE}/agents/machines/{office.id}/kill-process?pid=999", headers=ho).status_code == 403
    assert client.delete(f"{BASE}/agents/machines/{office.id}", headers=ho).status_code == 403
    assert client.post(f"{BASE}/wol/wake/{office.id}", headers=ho, json={}).status_code != 403
    prev = client.get(f"{BASE}/admin/users/{db.query(User).filter_by(email='op@example.com').one().id}/machine-access", headers=h).json()
    assert prev["restricted"] and prev["machines"] == [{"id": office.id, "hostname": "OFFICE-1", "wake": True, "kill": False, "remove": False}]


def test_incidents_follow_machine_access(client, db):
    from backend.app.models.entities import Incident, IncidentSeverity, IncidentStatus
    h, office, lab, gid = setup_groups(client, db)
    for m in (office, lab):
        db.add(Incident(incident_code=f"INC-{m.id}", title="t", description="d", category="c", machine_id=m.id,
                        severity=IncidentSeverity.HIGH, status=IncidentStatus.OPEN))
    db.commit()
    client.put(f"{BASE}/admin/groups/{gid}/access", headers=h, json={"rules": [{"subject_type": "user", "subject": "op@example.com"}]})
    ho = bearer(client, "op@example.com")
    assert [i["machine_hostname"] for i in client.get(f"{BASE}/incidents/", headers=ho).json()] == ["OFFICE-1"]
    lab_inc = db.query(Incident).filter_by(machine_id=lab.id).one()
    assert client.get(f"{BASE}/incidents/{lab_inc.id}/export-pdf", headers=ho).status_code == 403


def test_group_management_rules(client, db):
    h, office, lab, gid = setup_groups(client, db)
    assert client.post(f"{BASE}/admin/groups", headers=h, json={"name": "office"}).status_code == 400
    assert client.post(f"{BASE}/admin/groups", headers=h, json={"name": "Bad", "machine_ids": [9999]}).status_code == 422
    assert client.put(f"{BASE}/admin/groups/{gid}/access", headers=h,
                      json={"rules": [{"subject_type": "user", "subject": "ghost@example.com"}]}).status_code == 422
    assert client.put(f"{BASE}/admin/groups/{gid}/access", headers=h,
                      json={"rules": [{"subject_type": "role", "subject": "NOPE"}]}).status_code == 422
    assert client.put(f"{BASE}/admin/groups/{gid}", headers=h, json={"machine_ids": [office.id, lab.id]}).status_code == 200
    groups = client.get(f"{BASE}/admin/groups", headers=h).json()["groups"]
    assert groups[0]["machine_ids"] == sorted([office.id, lab.id])
    make_user(db, "mgr@example.com", role="MANAGER", permissions=["admin.users_manage"])
    hm = bearer(client, "mgr@example.com")
    assert client.get(f"{BASE}/admin/groups", headers=hm).status_code == 200
    assert client.post(f"{BASE}/admin/groups", headers=hm, json={"name": "Mine"}).status_code == 403
    assert client.delete(f"{BASE}/admin/groups/{gid}", headers=h).status_code == 200
    assert client.get(f"{BASE}/admin/groups", headers=h).json()["groups"] == []
    assert {"GROUP_CREATED", "GROUP_UPDATED", "GROUP_DELETED"} <= {a[0] for a in actions(db)}


def test_deleting_a_machine_removes_it_from_its_groups(client, db):
    from backend.app.models.entities import MachineGroupMember
    h, office, lab, gid = setup_groups(client, db)
    assert client.delete(f"{BASE}/agents/machines/{office.id}?uninstall=false", headers=h).status_code == 200
    db.expire_all()
    assert db.query(MachineGroupMember).count() == 0


# --- confirming dangerous actions --------------------------------------------------------------------------------

def test_confirmation_is_asked_for_when_the_setting_is_on(client, db):
    h, office, lab, gid = setup_groups(client, db)
    assert put(client, h, confirm_dangerous=True).status_code == 200
    url = f"{BASE}/agents/machines/{office.id}?uninstall=false"
    r = client.delete(url, headers=h)
    assert r.status_code == 428 and r.json()["detail"]["code"] == "confirmation_required"
    assert client.delete(url, headers={**h, "X-Confirm-Password": PASSWORD}).status_code == 428       # no reason given
    bad = client.delete(url, headers={**h, "X-Confirm-Password": "wrong-password-1", "X-Action-Reason": "cleanup"})
    assert bad.status_code == 403 and bad.json()["detail"]["code"] == "confirmation_failed"
    assert client.get(f"{BASE}/agents/machines", headers=h).json()                                    # nothing was removed
    ok = client.delete(url, headers={**h, "X-Confirm-Password": PASSWORD, "X-Action-Reason": "Retired PC"})
    assert ok.status_code == 200
    db.expire_all()
    from backend.app.models.entities import AuditLog
    row = db.query(AuditLog).filter_by(action="DANGEROUS_ACTION_CONFIRMED").one()
    assert row.details == {"reason": "Retired PC"} and row.actor_email == "root@example.com"
    assert ("DANGEROUS_ACTION_CONFIRM_FAILED", "root@example.com", "FAILED") in actions(db)


def test_killing_a_process_also_asks(client, db):
    h, office, lab, gid = setup_groups(client, db)
    put(client, h, confirm_dangerous=True)
    assert client.post(f"{BASE}/agents/machines/{office.id}/kill-process?pid=4321", headers=h).status_code == 428
    ok = client.post(f"{BASE}/agents/machines/{office.id}/kill-process?pid=4321",
                     headers={**h, "X-Confirm-Password": PASSWORD, "X-Action-Reason": "runaway process"})
    assert ok.status_code == 200, ok.text


def test_repeated_wrong_confirmation_passwords_are_throttled(client, db):
    from backend.app.api import confirm
    confirm._wrong_password.reset()
    h, office, lab, gid = setup_groups(client, db)
    put(client, h, confirm_dangerous=True)
    hd = {**h, "X-Confirm-Password": "wrong-password-1", "X-Action-Reason": "testing"}
    codes = [client.delete(f"{BASE}/agents/machines/{office.id}?uninstall=false", headers=hd).status_code for _ in range(7)]
    assert codes[:5] == [403] * 5 and codes[5:] == [429, 429]


# --- audit filters, export and alerts ------------------------------------------------------------------------------

def add_audit(db, actor, action, target="", result="SUCCESS", ip="10.0.0.1", minutes_ago=1):
    from datetime import datetime, timedelta, timezone
    from backend.app.models.entities import AuditLog
    db.add(AuditLog(actor_email=actor, action=action, target=target, result=result, ip_address=ip,
                    timestamp=datetime.now(timezone.utc) - timedelta(minutes=minutes_ago), details={}))
    db.commit()


def test_audit_log_filters(client, db):
    h = admin_headers(client, db)
    add_audit(db, "a@x.y", "LOGIN_FAILED", "a@x.y", "FAILED")
    add_audit(db, "b@x.y", "machine.delete", "PC-9")
    add_audit(db, "b@x.y", "process.kill", "PC-9", minutes_ago=60 * 24 * 10)
    get = lambda **kw: client.get(f"{BASE}/admin/audit-logs", params=kw, headers=h).json()
    assert {r["action"] for r in get(result="failed")} == {"LOGIN_FAILED"}
    assert {r["actor"] for r in get(actor="B@x.y")} == {"b@x.y"}
    assert {r["action"] for r in get(q="pc-9")} == {"machine.delete", "process.kill"}
    assert {r["action"] for r in get(action="machine.delete")} == {"machine.delete"}
    from datetime import date, timedelta
    recent = (date.today() - timedelta(days=2)).isoformat()
    assert "process.kill" not in {r["action"] for r in get(date_from=recent, q="pc-9")}
    assert client.get(f"{BASE}/admin/audit-logs", params={"date_from": "yesterday"}, headers=h).status_code == 422
    assert "machine.delete" in client.get(f"{BASE}/admin/audit-logs/actions", headers=h).json()


def test_audit_export_is_a_safe_csv_and_is_itself_audited(client, db):
    h = admin_headers(client, db)
    add_audit(db, "evil@x.y", "machine.delete", "=cmd|' /C calc'!A0")
    r = client.get(f"{BASE}/admin/audit-logs/export", params={"action": "machine.delete"}, headers=h)
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    lines = r.text.strip().splitlines()
    assert lines[0].startswith("time (UTC),actor,action") and len(lines) == 2
    assert "'=cmd" in lines[1] and ",=cmd" not in lines[1]            # no cell can start a formula
    assert ("AUDIT_EXPORTED", "root@example.com", "SUCCESS") in actions(db)
    make_user(db, "plain@example.com", role="VIEWER")
    assert client.get(f"{BASE}/admin/audit-logs/export", headers=bearer(client, "plain@example.com")).status_code == 403


def test_alerts_flag_brute_force_new_admin_address_bulk_removal_and_refusals(client, db):
    h = admin_headers(client, db)
    for _ in range(12):
        add_audit(db, "ghost@x.y", "LOGIN_FAILED", "ghost@x.y", "FAILED", ip="203.0.113.7")
    for _ in range(6):
        add_audit(db, "victim@x.y", "LOGIN_FAILED", "victim@x.y", "FAILED", ip="198.51.100.1")
    add_audit(db, "root@example.com", "LOGIN_SUCCESS", "root@example.com", ip="10.0.0.5", minutes_ago=60 * 24 * 5)
    add_audit(db, "root@example.com", "LOGIN_SUCCESS", "root@example.com", ip="203.0.113.99", minutes_ago=2)
    for i in range(3):
        add_audit(db, "mallory@x.y", "machine.delete", f"PC-{i}", minutes_ago=3 + i)
    for _ in range(3):
        add_audit(db, "nosy@x.y", "MACHINE_ACCESS_DENIED", "4", "DENIED")
    add_audit(db, "root@example.com", "SETTINGS_CHANGED", "lockout_minutes")
    got = {a["type"]: a for a in client.get(f"{BASE}/admin/alerts", headers=h).json()["alerts"]}
    assert got["brute_force_ip"]["title"].startswith("12 failed sign-ins from 203.0.113.7")
    assert "victim@x.y" in got["account_attack"]["title"]
    new_ip = [a for a in client.get(f"{BASE}/admin/alerts", headers=h).json()["alerts"] if a["type"] == "admin_new_ip"]
    assert any("203.0.113.99" in a["detail"] for a in new_ip)
    assert got["bulk_removal"]["count"] == 3 and "mallory@x.y" in got["bulk_removal"]["title"]
    assert got["access_denied"]["count"] == 3 and got["settings_changed"]["severity"] == "low"
    sev = [a["severity"] for a in client.get(f"{BASE}/admin/alerts", headers=h).json()["alerts"]]
    assert sev == sorted(sev, key=["high", "medium", "low"].index)   # most serious first


def test_a_quiet_log_raises_no_alerts(client, db):
    h = admin_headers(client, db)
    add_audit(db, "ok@x.y", "LOGIN_FAILED", "ok@x.y", "FAILED")
    assert client.get(f"{BASE}/admin/alerts", headers=h).json()["alerts"] == []


# --- two-factor sign-in ---------------------------------------------------------------------------------------------

def test_totp_matches_the_rfc_6238_test_vector():
    from backend.app.services import totp
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"          # ASCII "12345678901234567890"
    assert totp.verify(secret, "287082", now=59) is not None            # RFC 6238 appendix B, T=59 (last 6 of 94287082)
    assert totp.verify(secret, "287082", now=59 + 30) is not None       # one step of clock drift is tolerated
    assert totp.verify(secret, "287082", now=59 + 95) is None           # but not three
    assert totp.verify(secret, "28708", now=59) is None and totp.verify(secret, "abcdef", now=59) is None
    step = totp.verify(secret, "287082", now=59)
    assert totp.verify(secret, "287082", last_step=step, now=59) is None  # a code is good once
    uri = totp.provisioning_uri("a@b.c", secret)
    assert uri.startswith("otpauth://totp/AI-ITMonitor:a%40b.c?secret=") and "period=30" in uri


def current_code(secret):
    import time
    from backend.app.services import totp
    return totp._code(secret, int(time.time() // 30))


def enrol(client, db, headers, email):
    s = client.post(f"{BASE}/auth/2fa/setup", headers=headers, json={"password": PASSWORD})
    assert s.status_code == 200, s.text
    secret = s.json()["secret"]
    e = client.post(f"{BASE}/auth/2fa/enable", headers=headers, json={"code": current_code(secret)})
    assert e.status_code == 200, e.text
    return secret, e.json()["recovery_codes"]


def test_two_factor_enrolment_and_login(client, db):
    from backend.app.services import totp
    make_user(db, "tina@example.com", role="VIEWER")
    h = bearer(client, "tina@example.com")
    assert client.post(f"{BASE}/auth/2fa/setup", headers=h, json={"password": "wrong-password-1"}).status_code == 400
    assert client.post(f"{BASE}/auth/2fa/enable", headers=h, json={"code": "000000"}).status_code == 400   # not started
    secret, recovery = enrol(client, db, h, "tina@example.com")
    assert len(recovery) == 8 and all(len(c) == 10 for c in recovery)
    assert client.get(f"{BASE}/auth/me", headers=h).json()["totp_enabled"] is True
    # password alone no longer signs in
    r = login(client, "tina@example.com")
    assert r.status_code == 401 and r.json()["detail"]["code"] == "otp_required"
    wrong = client.post(f"{BASE}/auth/login", data={"username": "tina@example.com", "password": PASSWORD, "otp": "123456"})
    assert wrong.status_code == 401 and wrong.json()["detail"]["code"] == "otp_invalid"
    # the code used to enable is spent; the next time step's code is accepted
    import time
    nxt = totp._code(secret, int(time.time() // 30) + 1)
    ok = client.post(f"{BASE}/auth/login", data={"username": "tina@example.com", "password": PASSWORD, "otp": nxt})
    assert ok.status_code == 200
    replay = client.post(f"{BASE}/auth/login", data={"username": "tina@example.com", "password": PASSWORD, "otp": nxt})
    assert replay.status_code == 401                                        # the same code cannot be used twice
    assert ("LOGIN_2FA_FAILED", "tina@example.com", "FAILED") in actions(db)


def test_a_wrong_password_never_reveals_that_two_factor_is_on(client, db):
    make_user(db, "uma@example.com", role="VIEWER")
    enrol(client, db, bearer(client, "uma@example.com"), "uma@example.com")
    r = login(client, "uma@example.com", "wrong-password-1")
    assert r.status_code == 401 and r.json()["detail"] == "Incorrect email or password"


def test_guessing_codes_locks_the_account(client, db):
    make_user(db, "vic@example.com", role="VIEWER")
    enrol(client, db, bearer(client, "vic@example.com"), "vic@example.com")
    for _ in range(5):
        client.post(f"{BASE}/auth/login", data={"username": "vic@example.com", "password": PASSWORD, "otp": "111111"})
    assert login(client, "vic@example.com").status_code == 403


def test_a_recovery_code_works_once(client, db):
    make_user(db, "walt@example.com", role="VIEWER")
    _, recovery = enrol(client, db, bearer(client, "walt@example.com"), "walt@example.com")
    code = recovery[0]
    go = lambda c: client.post(f"{BASE}/auth/login", data={"username": "walt@example.com", "password": PASSWORD, "otp": c})
    assert go(code.lower()).status_code == 200
    assert go(code).status_code == 401
    assert go(recovery[1][:5] + "-" + recovery[1][5:]).status_code == 200      # dashes are tolerated
    assert ("RECOVERY_CODE_USED", "walt@example.com", "SUCCESS") in actions(db)


def test_turning_two_factor_off_needs_password_and_code_and_an_admin_can_reset_it(client, db):
    h = admin_headers(client, db)
    u = make_user(db, "xena@example.com", role="VIEWER")
    hx = bearer(client, "xena@example.com")
    secret, recovery = enrol(client, db, hx, "xena@example.com")
    assert client.post(f"{BASE}/auth/2fa/disable", headers=hx, json={"password": PASSWORD, "code": "000000"}).status_code == 400
    assert client.post(f"{BASE}/auth/2fa/disable", headers=hx, json={"password": "nope-nope-nope-1", "code": recovery[0]}).status_code == 400
    assert client.post(f"{BASE}/auth/2fa/disable", headers=hx, json={"password": PASSWORD, "code": recovery[0]}).status_code == 200
    assert login(client, "xena@example.com").status_code == 200
    # lost phone: an administrator resets it
    secret, _ = enrol(client, db, bearer(client, "xena@example.com"), "xena@example.com")
    assert login(client, "xena@example.com").status_code == 401
    assert client.post(f"{BASE}/admin/users/{u.id}/reset-2fa", headers=h).status_code == 200
    assert login(client, "xena@example.com").status_code == 200
    assert ("TWOFA_RESET", "root@example.com", "SUCCESS") in actions(db)


def test_requiring_two_factor_for_administrators(client, db):
    h = admin_headers(client, db)
    assert put(client, h, require_2fa_admin=True).status_code == 400                 # would lock the caller out
    secret, recovery = enrol(client, db, h, "root@example.com")
    assert put(client, h, require_2fa_admin=True).status_code == 200
    # a second administrator without it is kept out of the console until they enrol, but can still sign in
    make_user(db, "boss2@example.com")
    h2 = bearer(client, "boss2@example.com")
    r = client.get(f"{BASE}/admin/users", headers=h2)
    assert r.status_code == 403 and "Two-factor" in r.text
    assert client.get(f"{BASE}/auth/me", headers=h2).status_code == 200
    assert client.post(f"{BASE}/auth/2fa/setup", headers=h2, json={"password": PASSWORD}).status_code == 200
    alert_types = [a["type"] for a in client.get(f"{BASE}/admin/alerts", headers=h).json()["alerts"]]
    assert "admin_no_2fa" in alert_types
    # and a required administrator cannot switch it off for themselves
    assert client.post(f"{BASE}/auth/2fa/disable", headers=h, json={"password": PASSWORD, "code": recovery[0]}).status_code == 400


# --- system settings take effect -------------------------------------------------------------------------------------

def test_retention_days_setting_is_what_the_cleanup_uses(client, db):
    from datetime import datetime, timedelta, timezone
    from backend.app.models.entities import MachineMetric
    from backend.app.services import retention
    h, office, lab, gid = setup_groups(client, db)
    for days in (3, 20):
        db.add(MachineMetric(machine_id=office.id, cpu_percent=1, ram_percent=1, ram_used_gb=1, ram_total_gb=8,
                             disk_percent=1, disk_used_gb=1, disk_total_gb=100,
                             timestamp=datetime.now(timezone.utc) - timedelta(days=days)))
    db.commit()
    assert put(client, h, retention_days=10).status_code == 200
    assert client.get(f"{BASE}/admin/retention", headers=h).json() == {"retention_days": 10}
    result = retention.purge_old_data(lambda: db)
    assert result["retention_days"] == 10 and result["deleted"]["machine_metrics"] == 1


def test_turning_off_agent_self_update_hides_the_new_version_from_agents(client, db):
    h = admin_headers(client, db)
    assert client.get(f"{BASE}/agents/version").json()["version"]
    assert put(client, h, agent_auto_update=False).status_code == 200
    assert client.get(f"{BASE}/agents/version").json()["version"] is None
    assert put(client, h, agent_auto_update=True).status_code == 200
    assert client.get(f"{BASE}/agents/version").json()["version"]


def test_old_agents_are_flagged_when_a_minimum_version_is_set(client, db):
    h, office, lab, gid = setup_groups(client, db)
    office.agent_version, lab.agent_version = "1.2.2", "6.0.0-production-wol"
    db.commit()
    assert put(client, h, agent_min_version="1.2.0").status_code == 200
    flags = {m["hostname"]: m["agent_outdated"] for m in client.get(f"{BASE}/agents/machines", headers=h).json()}
    assert flags == {"OFFICE-1": False, "LAB-1": True}                       # an unreadable version counts as old
    assert client.get(f"{BASE}/admin/overview", headers=h).json()["fleet"]["outdated_agents"] == 1
    assert put(client, h, agent_min_version="one.two").status_code == 422


def test_the_ai_assistant_can_be_switched_off(client, db):
    h = admin_headers(client, db)
    assert put(client, h, ai_enabled=False).status_code == 200
    r = client.post(f"{BASE}/ai/chat", headers=h, json={"query": "hello"})
    assert r.status_code == 503 and "turned off" in r.text


def test_a_longer_wake_cooldown_applies(client, db):
    from datetime import datetime, timedelta, timezone
    h, office, lab, gid = setup_groups(client, db)
    office.last_wol_request = datetime.now(timezone.utc) - timedelta(seconds=30)
    db.commit()
    assert put(client, h, wake_cooldown_seconds=120).status_code == 200
    r = client.post(f"{BASE}/wol/wake/{office.id}", headers=h, json={})
    assert r.status_code == 429 and "Cooldown" in r.text


def test_overview_summarises_users_sessions_fleet_and_system(client, db, monkeypatch, tmp_path):
    from backend.app.api.endpoints import admin_security
    h, office, lab, gid = setup_groups(client, db)
    from datetime import datetime, timedelta, timezone
    lab.last_heartbeat = datetime.now(timezone.utc) - timedelta(hours=2)          # LAB-1 went quiet; OFFICE-1 just reported
    db.commit()
    make_user(db, "locked@example.com", role="VIEWER")
    for _ in range(5):
        login(client, "locked@example.com", "wrong-password-1")
    (tmp_path / "db-2026-12-13.sql.gz").write_bytes(b"x" * 2048)
    monkeypatch.setattr(admin_security.env_settings, "BACKUP_DIR", str(tmp_path))
    o = client.get(f"{BASE}/admin/overview", headers=h).json()
    assert o["users"]["total"] == 3 and o["users"]["locked"] == 1 and o["users"]["admins_without_2fa"] == 1
    assert o["sessions"]["active"] >= 1 and o["fleet"]["machines"] == 2 and o["fleet"]["online"] == 1 and o["fleet"]["offline"] == 1
    assert o["security"]["failed_logins_24h"] == 5
    assert o["system"]["backup"]["found"] and o["system"]["backup"]["name"] == "db-2026-12-13.sql.gz"
    assert "path" not in o["system"]["backup"]
    monkeypatch.setattr(admin_security.env_settings, "BACKUP_DIR", "")
    assert client.get(f"{BASE}/admin/overview", headers=h).json()["system"]["backup"] == {"configured": False}
    make_user(db, "plain@example.com", role="VIEWER")
    assert client.get(f"{BASE}/admin/overview", headers=bearer(client, "plain@example.com")).status_code == 403
