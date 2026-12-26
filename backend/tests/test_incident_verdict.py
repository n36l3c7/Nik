"""The verdict of an incident: the fields, who gave it, and how it is read and written."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app import incident_types
from app.automation import triggers

from .test_api_layer import _analyst
from .test_file_actions import act, chain, done

VERDICT_KEYS = ("verdict", "verdict_confidence", "verdict_note", "verdict_source")


def _made(admin: TestClient, **body) -> dict:
    answer = admin.post("/api/incidents", json={"name": "Case", **body})
    assert answer.status_code == 201, answer.text
    return answer.json()


def test_an_incident_states_each_part_of_its_verdict_even_when_it_has_none(admin: TestClient):
    plain = _made(admin)
    assert {name: plain[name] for name in VERDICT_KEYS} == dict.fromkeys(VERDICT_KEYS)
    (row,) = admin.get("/api/incidents?view=summary").json()["incidents"]
    assert row["verdict"] is None and row["verdict_confidence"] is None


def test_the_verdict_is_written_at_the_top_level_and_the_server_says_who_gave_it(admin: TestClient):
    made = _made(admin, verdict="undetermined", verdict_confidence=0, verdict_source="somebody else")
    assert made["verdict"] == "undetermined" and made["verdict_confidence"] == 0
    assert made["verdict_source"] == "admin" and made["fields"]["verdict_source"] == "admin"

    caller, key = _analyst(admin)
    patched = caller.patch(
        f"/api/incidents/{made['id']}",
        headers=key,
        json={"verdict": "true_positive", "verdict_confidence": "90", "verdict_note": "Seen twice"},
    )
    assert patched.status_code == 200, patched.text
    one = patched.json()
    assert (one["verdict"], one["verdict_confidence"], one["verdict_note"]) == ("true_positive", 90, "Seen twice")
    assert one["verdict_source"] == "api:magi"
    (row,) = admin.get("/api/incidents?view=summary").json()["incidents"]
    assert row["verdict"] == "true_positive" and row["verdict_confidence"] == 90

    # The note alone does not change who gave the verdict.
    noted = admin.patch(f"/api/incidents/{made['id']}", json={"verdict_note": "Again"}).json()
    assert noted["verdict_source"] == "api:magi"
    # With neither the verdict nor its confidence, nobody gave one.
    emptied = admin.patch(f"/api/incidents/{made['id']}", json={"verdict": None, "verdict_confidence": None}).json()
    assert emptied["verdict"] is None and emptied["verdict_source"] is None
    entries = [e["details"] for e in admin.get("/api/audit").json()["entries"] if e["action"] == "incident.field"]
    assert any(entry.startswith("Set Verdict: undetermined → true_positive") for entry in entries)


def test_what_is_not_a_verdict_or_a_confidence_is_refused(admin: TestClient):
    made = _made(admin)
    address = f"/api/incidents/{made['id']}"
    assert admin.patch(address, json={"verdict": "maybe"}).status_code == 400
    for wrong in (101, -1, 50.5, "high", True):
        refused = admin.patch(address, json={"verdict_confidence": wrong})
        assert refused.status_code == 400, wrong
        assert "Verdict confidence" in refused.json()["detail"]
    assert admin.post("/api/incidents", json={"name": "No", "verdict_confidence": 200}).status_code == 400
    assert admin.patch(f"{address}/fields", json={"changes": {"verdict_source": "me"}}).status_code == 400
    assert admin.get(address).json()["verdict_confidence"] is None
    # Sent with the incident, under its fields too, who gave it is left out without a word.
    sent = admin.patch(address, json={"verdict_source": "me", "fields": {"verdict_source": "me", "verdict": None}})
    assert sent.status_code == 200 and sent.json()["verdict_source"] is None


def test_the_fields_route_sets_it_and_the_event_names_what_changed(admin: TestClient, monkeypatch):
    made = _made(admin)
    told: list[list[str]] = []
    real = triggers.incident_changed

    def seen(db, incident, kind, changed=None):
        told.append(list(changed or []))
        return real(db, incident, kind, changed)

    monkeypatch.setattr(triggers, "incident_changed", seen)
    changes = {"verdict": "false_positive", "verdict_confidence": 75}
    answer = admin.patch(f"/api/incidents/{made['id']}/fields", json={"changes": changes})
    assert answer.status_code == 200, answer.text
    assert told == [["verdict", "verdict_confidence", "verdict_source"]]
    found = admin.get("/api/incidents?view=summary&q=verdict:false_positive verdict_confidence:>=70").json()
    assert [row["id"] for row in found["incidents"]] == [made["id"]]


def test_the_side_panel_of_the_shipped_types_shows_the_verdict(admin: TestClient):
    types = admin.get("/api/incident-types").json()["types"]
    for item in types:
        panel = next(section for section in item["layout"]["sections"] if section["key"])
        assert panel["fields"] == list(incident_types.KEY_FIELDS)
    assert {"verdict", "verdict_confidence"} <= set(incident_types.KEY_FIELDS)


def test_a_playbook_sets_the_verdict_and_reads_it(admin: TestClient):
    made = _made(admin)
    playbook_id = chain(
        admin,
        "Judge",
        act("set", "nik.set-incident-field", field="verdict", value="false_positive"),
        act("sure", "nik.set-incident-field", field="verdict_confidence", value="0"),
        act("note", "nik.add-note", text="{{ incident.verdict }} {{ incident.verdict_confidence }}"),
    )
    run = done(admin, playbook_id, objectKind="incident", objectId=made["id"])
    assert run["status"] == "done", run
    read = admin.get(f"/api/incidents/{made['id']}").json()
    assert (read["verdict"], read["verdict_confidence"]) == ("false_positive", 0)
    assert read["verdict_source"] == "nik-automation"
    assert read["notes"][-1]["text"] == "false_positive 0"
