"""What every request goes through (7.5, ``core/api_layer.py``): the body of an error, the
``Idempotency-Key`` of a POST, the mark of a call made on behalf of MAGI; and what an
integration reads first: whose key it holds, and the TLP of an incident."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.core import errors, idempotency, origin
from app.core.db import SessionLocal
from app.core.models import IdempotencyRecord
from app.main import app as fastapi_app
from tests.conftest import make_key


def _analyst(admin: TestClient, label: str = "magi") -> tuple[TestClient, dict]:
    return TestClient(fastapi_app), make_key(admin, label=label, roles=["analyst"])


# --- errors ----------------------------------------------------------------------------


def test_every_refusal_has_a_code_a_message_and_details(admin: TestClient):
    caller, key = _analyst(admin)
    cases = {
        "not_authenticated": caller.get("/api/incidents"),
        "not_found": caller.get("/api/incidents/nope", headers=key),
        "forbidden": caller.get("/api/users", headers=key),
        "validation_error": caller.post("/api/incidents", headers=key, json=[1]),
        "method_not_allowed": caller.put("/api/incidents", headers=key),
    }
    for code, answer in cases.items():
        body = answer.json()
        assert body["code"] == code, body
        assert isinstance(body["message"], str) and body["message"]
        assert "details" in body
        # What clients written before 7.5 read is still there.
        assert "detail" in body
    assert cases["not_found"].json()["message"] == "Incident not found"
    refused = cases["validation_error"].json()
    assert refused["details"][0]["loc"] == ["body"] and refused["details"] == refused["detail"]


def test_a_code_a_route_gives_is_kept_and_what_it_adds_becomes_the_details(admin: TestClient):
    caller, key = _analyst(admin)
    answer = caller.get("/api/incidents?q=severity:%3E%3D", headers=key)
    assert answer.status_code == 422
    body = answer.json()
    assert body["code"] == "unprocessable" and body["details"]["query"] == body["query"]
    crossed = caller.post("/api/incidents", headers={**key, "Sec-Fetch-Site": "cross-site"}, json={"name": "x"})
    assert crossed.status_code == 403 and crossed.json()["code"] == "cross_site"


def test_the_body_of_an_error_is_built_from_whatever_was_answered():
    assert errors.body(404, {"detail": "Gone"}) == {
        "detail": "Gone",
        "code": "not_found",
        "message": "Gone",
        "details": None,
    }
    assert errors.body(418, {})["code"] == "refused"
    assert errors.body(503, {"error": "busy"})["message"] == "busy"
    kept = errors.body(409, {"detail": "Archived", "archived": True})
    assert kept["code"] == "conflict" and kept["details"] == {"archived": True}
    assert errors.completed(500, b"Internal Server Error", "text/plain") is not None
    # Already whole: nothing to do.
    assert errors.completed(404, b'{"code":"a","message":"b","details":null}', "application/json") is None


def test_an_answer_that_is_not_an_error_is_not_touched(admin: TestClient):
    caller, key = _analyst(admin)
    made = caller.post("/api/incidents", headers=key, json={"name": "Plain"})
    assert made.status_code == 201 and "code" not in made.json()
    assert caller.get(f"/api/incidents/{made.json()['id']}", headers=key).headers["ETag"] == '"0"'


# --- Idempotency-Key -------------------------------------------------------------------


def test_a_post_sent_twice_with_the_same_key_is_done_once(admin: TestClient):
    caller, key = _analyst(admin)
    once = {**key, "Idempotency-Key": "run-1-step-a"}
    first = caller.post("/api/incidents", headers=once, json={"name": "Once"})
    again = caller.post("/api/incidents", headers=once, json={"name": "Once"})
    assert first.status_code == again.status_code == 201
    assert again.json() == first.json()
    assert again.headers["Idempotency-Replayed"] == "true" and again.headers["ETag"] == first.headers["ETag"]
    assert "Idempotency-Replayed" not in first.headers
    assert len(caller.get("/api/incidents?view=summary", headers=key).json()["incidents"]) == 1


def test_the_same_key_with_another_body_is_refused(admin: TestClient):
    caller, key = _analyst(admin)
    once = {**key, "Idempotency-Key": "k"}
    assert caller.post("/api/incidents", headers=once, json={"name": "One"}).status_code == 201
    other = caller.post("/api/incidents", headers=once, json={"name": "Two"})
    assert other.status_code == 422 and other.json()["code"] == "idempotency_key_reused"


def test_a_key_is_of_its_caller_and_of_its_address(admin: TestClient):
    caller, key = _analyst(admin)
    _, other = _analyst(admin, "other")
    first = caller.post("/api/incidents", headers={**key, "Idempotency-Key": "k"}, json={"name": "Mine"})
    second = caller.post("/api/incidents", headers={**other, "Idempotency-Key": "k"}, json={"name": "Mine"})
    assert second.status_code == 201 and second.json()["id"] != first.json()["id"]
    assert "Idempotency-Replayed" not in second.headers
    # The key itself is not what is stored.
    with SessionLocal() as db:
        assert all(row.key.startswith("v2:") and "k" != row.key for row in db.query(IdempotencyRecord).all())


def test_a_refused_request_can_be_sent_again(admin: TestClient):
    caller, key = _analyst(admin)
    once = {**key, "Idempotency-Key": "retry"}
    assert caller.post("/api/incidents/nope/notes", headers=once, json={"text": "x"}).status_code == 404
    made = caller.post("/api/incidents", headers=key, json={"name": "Later"}).json()["id"]
    with SessionLocal() as db:
        assert db.query(IdempotencyRecord).count() == 0
    assert caller.post(f"/api/incidents/{made}/notes", headers=once, json={"text": "x"}).status_code == 201


def test_a_request_still_being_worked_on_is_not_run_beside_itself(admin: TestClient):
    caller, key = _analyst(admin)
    once = {**key, "Idempotency-Key": "slow"}
    body = b'{"name":"Slow"}'
    stored_as = idempotency.record_key(idempotency.caller_of(key["X-API-Key"], None), "POST", "/api/incidents", "slow")
    assert idempotency.begin(SessionLocal, stored_as, idempotency.body_hash(body))[0] == "run"
    busy = caller.post("/api/incidents", headers={**once, "Content-Type": "application/json"}, content=body)
    assert busy.status_code == 409 and busy.json()["code"] == "idempotency_in_progress"
    assert busy.headers["Retry-After"] == "2"
    # The first one ended without an answer to keep: the key is free again.
    idempotency.finish(SessionLocal, stored_as, idempotency.body_hash(body), 500, None)
    assert (
        caller.post("/api/incidents", headers={**once, "Content-Type": "application/json"}, content=body).status_code
        == 201
    )


def test_a_key_that_is_not_one_is_refused(admin: TestClient):
    caller, key = _analyst(admin)
    long = caller.post("/api/incidents", headers={**key, "Idempotency-Key": "x" * 201}, json={"name": "x"})
    assert long.status_code == 422 and long.json()["code"] == "idempotency_key_invalid"


# --- on behalf of MAGI -----------------------------------------------------------------


def test_a_change_asked_through_magi_says_so_in_the_audit_log(admin: TestClient):
    caller, key = _analyst(admin)
    magi = {
        **key,
        "X-MAGI-Session": "5d6c0b0e",
        "X-MAGI-Run": "a41f",
        "X-MAGI-On-Behalf-Of": "anna.b",
        "X-MAGI-Approved-By": "marco.r\r\nX-Evil: 1",
    }
    made = caller.post("/api/incidents", headers=magi, json={"name": "Asked elsewhere"}).json()["id"]
    caller.patch(f"/api/incidents/{made}", headers=magi, json={"status": "in_progress"})
    caller.patch(f"/api/incidents/{made}", headers=key, json={"severity": "high"})
    entries = admin.get("/api/audit?limit=20").json()["entries"]
    marked = [e for e in entries if "MAGI" in e["details"]]
    assert marked and all(e["actor"] == "api:magi" for e in marked)
    assert any(
        e["details"].endswith(" · MAGI session 5d6c0b0e, run a41f, for anna.b, approved by marco.rX-Evil: 1")
        for e in marked
    )
    # A call without the headers is not marked, and the headers give nothing the key does not.
    assert any("severity" in e["details"].lower() and "MAGI" not in e["details"] for e in entries)
    assert caller.get("/api/users", headers=magi).status_code == 403


def test_the_headers_of_magi_mean_nothing_without_a_key(admin: TestClient):
    made = admin.post("/api/incidents", json={"name": "By a person"}, headers={"X-MAGI-On-Behalf-Of": "somebody"})
    assert made.status_code == 201
    assert all("MAGI" not in e["details"] for e in admin.get("/api/audit?limit=20").json()["entries"])


@pytest.mark.parametrize(
    ("sent", "stored"),
    [
        ("anna.b", "anna.b"),
        ("Mario%20Rossi%20Niccol%C3%B2", "Mario Rossi Niccolò"),
        ("anna%0d%0aX-Evil:%201%00%C2%85%C2%B7", "annaX-Evil: 1"),
        ("100%", "100%"),
        ("a%ZZb", "a%ZZb"),
        ("a%FFb", "a\ufffdb"),
        ("%C3%A8" * 200, "è" * 120),
        ("%0d%0a", None),
    ],
)
def test_the_values_of_the_magi_headers_are_decoded_and_cleaned(sent, stored):
    said = origin.magi_of({"x-magi-on-behalf-of": sent})
    assert said == (None if stored is None else {"for": stored})


# --- what an integration reads first ---------------------------------------------------


def test_a_key_is_told_whose_key_it_is(admin: TestClient):
    caller, key = _analyst(admin)
    me = caller.get("/api/auth/me", headers=key)
    assert me.status_code == 200
    answer = me.json()
    created = answer["user"].pop("createdAt")
    assert answer["user"] == {
        "id": "api:magi",
        "username": "api:magi",
        "roles": ["analyst"],
        "permissions": ["automation.run", "read", "write"],
        "createdBy": "admin",
        "disabled": False,
        "key": True,
        "secondFactor": False,
        "secondFactorRequired": False,
    }
    # The record of the key is beside it, and there is no session.
    assert created and answer["apiKey"]["label"] == "magi" and answer["apiKey"]["createdAt"] == created
    assert set(answer) == {"user", "apiKey", "server"}
    assert caller.get("/api/auth/me", headers={"X-API-Key": "nik_wrong"}).status_code == 401
    person = admin.get("/api/auth/me").json()
    assert person["user"]["username"] == "admin" and person["user"]["key"] is False and "session" in person


def test_an_incident_always_states_its_tlp_and_its_address(admin: TestClient):
    caller, key = _analyst(admin)
    made = caller.post("/api/incidents", headers=key, json={"name": "Stated", "tlp": "green"})
    assert made.status_code == 201
    one = made.json()
    assert one["tlp"] == "green" and one["fields"]["tlp"] == "green"
    assert one["web_url"] == f"/incident/{one['id']}"
    plain = caller.post("/api/incidents", headers=key, json={"name": "Not stated"}).json()
    assert plain["tlp"] == "amber" and "tlp" not in plain["fields"]
    # Written at the top level it goes through the field, which refuses what is not a level.
    raised = caller.patch(
        f"/api/incidents/{plain['id']}", headers=key, json={"tlp": "red", "web_url": "https://evil.test/"}
    )
    assert raised.status_code == 200 and raised.json()["tlp"] == "red"
    assert raised.json()["web_url"] == f"/incident/{plain['id']}"
    assert caller.patch(f"/api/incidents/{plain['id']}", headers=key, json={"tlp": "purple"}).status_code == 400
    read = caller.get(f"/api/incidents/{plain['id']}", headers=key).json()
    assert read["tlp"] == "red"
    rows = {r["id"]: r for r in caller.get("/api/incidents?view=summary", headers=key).json()["incidents"]}
    assert rows[plain["id"]]["tlp"] == "red" and rows[one["id"]]["tlp"] == "green"
    assert rows[one["id"]]["web_url"] == one["web_url"]
