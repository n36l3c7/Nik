"""Roles as tags: what they grant, how accounts and keys take them, and the
accounts of releases before 4.0."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.automation import nik_actions
from app.core import permissions
from app.core.db import SessionLocal
from app.core.permissions import ALL, ROLE_PERMISSIONS, ROLES, RoleError, clean_roles, permissions_of
from app.main import app as fastapi_app
from tests.conftest import make_key


def _user(admin: TestClient, username: str, **body) -> dict:
    res = admin.post("/api/users", json={"username": username, "password": "password1", **body})
    assert res.status_code == 201, res.text
    return res.json()["user"]


def _signed_in(username: str) -> TestClient:
    client = TestClient(fastapi_app)
    assert client.post("/api/auth/login", json={"username": username, "password": "password1"}).status_code == 200
    return client


# --------------------------------------------------------------------------- #
# The table
# --------------------------------------------------------------------------- #
def test_the_roles_grant_what_the_table_says():
    assert permissions_of(["viewer"]) == {"read"}
    assert permissions_of(["analyst"]) == {"read", "write", "automation.run"}
    assert permissions_of(["playbooks"]) == {"automation.run", "automation.edit", "automation.debug", "lists.manage"}
    assert permissions_of(["connectors"]) == {"connectors.manage"}
    assert permissions_of(["rules"]) == {"rules.manage"}
    assert permissions_of(["audit"]) == {"audit.read"}
    assert permissions_of(["dashboards"]) == {"dashboards.share"}
    assert permissions_of(["admin"]) == ALL
    # Roles add up; an unknown name grants nothing.
    assert permissions_of(["viewer", "audit", "nope"]) == {"read", "audit.read"}
    assert permissions_of([]) == permissions_of(None) == frozenset()
    # What only an admin holds.
    others = set().union(*(ROLE_PERMISSIONS[role] for role in ROLES if role != "admin"))
    assert ALL - others == {"automation.open", "incidents.configure", "content.manage", "admin"}
    # The system account of the automation engine reads and writes inside Nik, nothing else.
    assert ROLE_PERMISSIONS[permissions.SYSTEM_ROLE] == {"read", "write"} and permissions.SYSTEM_ROLE not in ROLES


def test_roles_are_stored_clean():
    assert clean_roles(["admin", "viewer", "viewer"]) == ["viewer", "admin"]  # once each, in the order shown
    for bad in ([], None, "admin", ["root"], ["automation"], [1], ["analyst", ""]):
        with pytest.raises(RoleError):
            clean_roles(bad)
    assert permissions.stored_roles(["analyst", "gone", 3]) == ["analyst"]
    assert permissions.stored_roles(None) == permissions.stored_roles("admin") == []


# --------------------------------------------------------------------------- #
# Accounts
# --------------------------------------------------------------------------- #
def test_me_answers_with_the_roles_and_what_they_grant(admin: TestClient):
    me = admin.get("/api/auth/me").json()["user"]
    assert me["roles"] == ["admin"] and me["permissions"] == sorted(ALL)
    _user(admin, "vera", roles=["viewer", "audit"])
    vera = _signed_in("vera").get("/api/auth/me").json()["user"]
    assert vera["roles"] == ["viewer", "audit"] and "role" not in vera
    assert vera["permissions"] == ["audit.read", "read"]


def test_an_account_takes_several_roles_and_they_add_up(admin: TestClient):
    anna = _user(admin, "anna", roles=["analyst", "rules"])
    assert anna["roles"] == ["analyst", "rules"]
    session = _signed_in("anna")
    assert session.get("/api/incidents").status_code == 200
    rule = {"name": "mine", "source": "rule a { condition: true }", "enabled": True}
    assert session.post("/api/yara-rules", json=rule).status_code == 201  # rules.manage, without being an admin
    assert session.get("/api/audit").status_code == 403
    assert session.get("/api/users").status_code == 403

    # A role given or taken away ends the sessions of the account: the person signs in again, with the new ones.
    res = admin.patch(f"/api/users/{anna['id']}", json={"roles": ["viewer", "audit"]})
    assert res.json()["user"]["roles"] == ["viewer", "audit"]
    assert session.get("/api/audit").status_code == 401
    session = _signed_in("anna")
    assert session.get("/api/audit").status_code == 200
    assert session.post("/api/yara-rules", json=rule).status_code == 403
    assert session.post("/api/incidents", json={"id": "i1", "data": {}}).status_code == 403
    assert session.get("/api/incidents").status_code == 200
    entry = admin.get("/api/audit?q=roles").json()["entries"][0]
    assert "roles analyst, rules → viewer, audit" in entry["details"]


def test_an_account_with_a_single_narrow_role_signs_in_and_sees_only_its_part(admin: TestClient):
    _user(admin, "otto", roles=["audit"])
    otto = _signed_in("otto")
    assert otto.get("/api/auth/me").json()["user"]["permissions"] == ["audit.read"]
    assert otto.get("/api/audit").status_code == 200
    assert otto.delete("/api/audit").status_code == 403  # nobody but an admin clears the log
    assert otto.get("/api/incidents").status_code == 403
    assert otto.get("/api/artifacts").status_code == 403
    # What every signed-in account needs to work: the settings, the names, its own password.
    assert otto.get("/api/settings").status_code == 200
    assert otto.get("/api/users/names").status_code == 200
    change = {"currentPassword": "password1", "newPassword": "password2"}
    assert otto.put("/api/users/me/password", json=change).status_code == 204


def test_roles_are_validated_and_only_an_admin_gives_them(admin: TestClient):
    for bad in ([], ["root"], ["automation"], ["analyst", "nope"]):
        res = admin.post("/api/users", json={"username": "x", "password": "password1", "roles": bad})
        assert res.status_code == 400, bad
    anna = _user(admin, "anna")
    assert anna["roles"] == ["analyst"]  # the default
    assert admin.patch(f"/api/users/{anna['id']}", json={"roles": []}).status_code == 400
    assert admin.patch(f"/api/users/{anna['id']}", json={"roles": ["automation"]}).status_code == 400
    session = _signed_in("anna")
    assert session.patch(f"/api/users/{anna['id']}", json={"roles": ["admin"]}).status_code == 403
    assert session.post("/api/users", json={"username": "y", "password": "password1"}).status_code == 403
    assert session.post("/api/keys", json={"label": "mine", "roles": ["admin"]}).status_code == 403


def test_there_is_always_an_admin_and_nobody_removes_their_own(admin: TestClient):
    me = admin.get("/api/auth/me").json()["user"]
    res = admin.patch(f"/api/users/{me['id']}", json={"roles": ["analyst", "rules"]})
    assert res.status_code == 400 and "your own account" in res.json()["detail"]
    # Adding roles to oneself is fine as long as admin stays.
    res = admin.patch(f"/api/users/{me['id']}", json={"roles": ["admin", "analyst"]})
    assert res.status_code == 200 and res.json()["user"]["roles"] == ["analyst", "admin"]
    # Through a key there is no "own account": the last admin is still protected.
    key = make_key(admin, label="adm", roles=["admin"])
    caller = TestClient(fastapi_app)
    res = caller.patch(f"/api/users/{me['id']}", headers=key, json={"roles": ["analyst"]})
    assert res.status_code == 400 and "at least one admin" in res.json()["detail"]
    # An admin among other roles counts as an admin.
    _user(admin, "boss", roles=["viewer", "admin"])
    assert caller.patch(f"/api/users/{me['id']}", headers=key, json={"roles": ["analyst"]}).status_code == 200


def test_the_single_role_of_older_clients_is_refused_with_what_to_send(admin: TestClient):
    res = admin.post("/api/users", json={"username": "old", "password": "password1", "role": "admin"})
    assert res.status_code == 400 and res.json()["detail"].startswith('"role" is no longer accepted: send "roles"')
    assert "old" not in {u["username"] for u in admin.get("/api/users").json()["users"]}
    anna = _user(admin, "anna")
    assert "role" not in anna
    # Refused even next to ``roles``: the caller is told, rather than left to guess which one was read.
    for body in ({"role": "admin"}, {"role": "admin", "roles": ["viewer"]}, {"role": None}):
        res = admin.patch(f"/api/users/{anna['id']}", json=body)
        assert res.status_code == 400 and "no longer accepted" in res.json()["detail"], body
    assert admin.get("/api/users").json()["users"][-1]["roles"] == ["analyst"]


# --------------------------------------------------------------------------- #
# API keys
# --------------------------------------------------------------------------- #
def test_a_key_takes_roles_like_an_account(admin: TestClient):
    res = admin.post("/api/keys", json={"label": "feed", "roles": ["viewer"]})
    assert res.status_code == 201
    record = res.json()["apiKey"]
    assert record["roles"] == ["viewer"] and "role" not in record and "scopes" not in record
    key = {"X-API-Key": res.json()["key"]}
    caller = TestClient(fastapi_app)
    assert caller.get("/api/incidents", headers=key).status_code == 200
    assert caller.post("/api/incidents", headers=key, json={"id": "x", "data": {}}).status_code == 403

    rules = make_key(admin, label="rules", roles=["rules"])
    assert caller.get("/api/yara-rules", headers=rules).status_code == 200
    assert caller.get("/api/incidents", headers=rules).status_code == 403

    listed = {k["label"]: k for k in admin.get("/api/keys").json()["keys"]}
    assert listed["rules"]["roles"] == ["rules"] and "scopes" not in listed["rules"]
    for bad in ([], ["root"], ["automation"]):
        assert admin.post("/api/keys", json={"label": "bad", "roles": bad}).status_code == 400


def test_a_key_reads_what_it_is_and_what_it_may_do(admin: TestClient):
    """``GET /api/auth/me`` answers a key as it answers a person: the same place for the
    roles and the permissions, the key named as the audit log names it, and no session."""
    made = admin.post("/api/keys", json={"label": "magi", "roles": ["analyst"]})
    assert made.status_code == 201
    record = made.json()["apiKey"]
    caller = TestClient(fastapi_app)
    res = caller.get("/api/auth/me", headers={"X-API-Key": made.json()["key"]})
    assert res.status_code == 200, res.text
    answer = res.json()
    assert answer["user"]["username"] == "api:magi"
    assert answer["user"]["id"] == "api:magi" and answer["user"]["key"] is True
    assert answer["apiKey"]["id"] == record["id"]
    assert answer["user"]["roles"] == ["analyst"]
    assert answer["user"]["permissions"] == sorted(ROLE_PERMISSIONS["analyst"])
    assert answer["user"]["secondFactor"] is False and answer["user"]["disabled"] is False
    assert answer["apiKey"]["label"] == "magi" and answer["apiKey"]["prefix"] == record["prefix"]
    assert "session" not in answer
    # Nothing of the secret, and nothing of a person, is in the answer.
    assert made.json()["key"] not in res.text and "nik_session" not in res.headers.get("set-cookie", "")
    # A person is answered as before: no key in the answer, a session in it.
    person = admin.get("/api/auth/me").json()
    assert "apiKey" not in person and "session" in person

    # A key that is wrong or revoked is nobody, here as everywhere.
    assert caller.get("/api/auth/me", headers={"X-API-Key": "nik_" + "0" * 43}).status_code == 401
    assert admin.delete(f"/api/keys/{record['id']}").status_code in (200, 204)
    assert caller.get("/api/auth/me", headers={"X-API-Key": made.json()["key"]}).status_code == 401
    # A wrong key is not rescued by a good session sent with it.
    assert admin.get("/api/auth/me", headers={"X-API-Key": "nik_" + "0" * 43}).status_code == 401


def test_a_key_request_of_an_older_client_is_refused_with_what_to_send(admin: TestClient):
    assert admin.post("/api/keys", json={"label": "k"}).json()["apiKey"]["roles"] == ["analyst"]
    # A key asked for with the read scope alone must not come out as one that writes.
    for body in ({"scopes": ["read"]}, {"role": "analyst"}, {"role": "admin", "roles": ["admin"]}):
        res = admin.post("/api/keys", json={"label": "old", **body})
        assert res.status_code == 400 and 'send "roles"' in res.json()["detail"], body
    assert [k["label"] for k in admin.get("/api/keys").json()["keys"]] == ["k"]


# --------------------------------------------------------------------------- #
# Backup
# --------------------------------------------------------------------------- #
def test_a_backup_carries_the_roles_and_an_older_one_is_read(admin: TestClient):
    _user(admin, "vera", roles=["viewer", "audit"])
    backup = admin.get("/api/backup/export").json()
    by_name = {u["username"]: u for u in backup["users"]}
    assert by_name["vera"]["roles"] == ["viewer", "audit"] and "role" not in by_name["vera"]
    assert by_name["admin"]["roles"] == ["admin"]

    # A file of a release before 4.0 has the single role only, and is still read. The import adds the
    # accounts that are not here; one that is here keeps its roles, whatever the file says of it.
    for user in backup["users"]:
        del user["roles"]
    by_name["admin"]["role"] = "admin"
    by_name["vera"]["role"] = "admin"
    backup["users"].append(
        {"id": "u9", "username": "paul", "passwordHash": by_name["vera"]["passwordHash"], "role": "analyst"}
    )
    backup["users"].append(
        {"id": "u10", "username": "rita", "passwordHash": by_name["vera"]["passwordHash"], "role": "admin"}
    )
    assert admin.post("/api/backup/import", json=backup).status_code == 200
    users = {u["username"]: u["roles"] for u in admin.get("/api/users").json()["users"]}
    assert users == {"admin": ["admin"], "vera": ["viewer", "audit"], "paul": ["analyst"], "rita": ["admin"]}


def test_the_admin_who_imports_a_file_is_not_changed_by_it(admin: TestClient):
    backup = admin.get("/api/backup/export").json()
    backup["users"][0]["roles"] = ["viewer"]
    assert admin.post("/api/backup/import", json=backup).status_code == 200
    assert admin.get("/api/auth/me").json()["user"]["roles"] == ["admin"]


def test_a_key_that_reads_looks_up_one_account(admin: TestClient):
    made = _user(admin, "Vera", roles=["viewer"])
    viewer = TestClient(admin.app)
    key = make_key(admin, label="magi", roles=["viewer"])

    def look(**params):
        return viewer.get("/api/users/lookup", headers=key, params=params)

    found = look(username="vERA")
    assert found.status_code == 200
    assert found.json() == {
        "exists": True,
        "id": made["id"],
        "username": "Vera",
        "display_name": "Vera",
        "disabled": False,
        "roles": ["viewer"],
        "magi_username": None,
    }
    assert look(username="nobody").json() == {"exists": False}
    assert look(magi_username="vera.r").json() == {"exists": False}

    changed = admin.patch(f"/api/users/{made['id']}", json={"magiUsername": " Vera.R ", "disabled": True})
    assert changed.status_code == 200 and changed.json()["user"]["magi_username"] == "Vera.R"
    by_magi = look(magi_username="vera.r").json()
    assert by_magi["username"] == "Vera" and by_magi["disabled"] is True and by_magi["magi_username"] == "Vera.R"
    listed = {u["username"]: u["magi_username"] for u in admin.get("/api/users").json()["users"]}
    assert listed == {"admin": None, "Vera": "Vera.R"}

    assert look().status_code == 422
    assert look(username="vera", magi_username="vera.r").status_code == 422
    assert look(username="  ").status_code == 422
    assert look(username="a\x07b").status_code == 422
    assert look(username="x" * 201).status_code == 422
    assert TestClient(admin.app).get("/api/users/lookup?username=vera").status_code == 401


def test_the_automation_account_is_not_found_by_the_lookup(admin: TestClient):
    with SessionLocal() as db:
        nik_actions.system_user(db)
        db.commit()
    assert admin.get("/api/users/lookup?username=nik-automation").json() == {"exists": False}


def test_a_username_in_magi_is_one_accounts_and_can_be_taken_away(admin: TestClient):
    first = _user(admin, "anna", magiUsername="a.smith")
    assert first["magi_username"] == "a.smith"
    second = _user(admin, "bruno")
    path = f"/api/users/{second['id']}"
    assert admin.patch(path, json={"magiUsername": "A.Smith"}).status_code == 400
    assert admin.patch(path, json={"magiUsername": "x" * 201}).status_code == 400
    assert admin.patch(path, json={"magiUsername": "a\tb"}).status_code == 400
    assert admin.patch(f"/api/users/{first['id']}", json={"magiUsername": ""}).json()["user"]["magi_username"] is None
    assert admin.patch(path, json={"magiUsername": "a.smith"}).status_code == 200
