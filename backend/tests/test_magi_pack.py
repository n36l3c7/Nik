"""The playbook of the MAGI pack: what it does with each verdict, and what a dry run of it sends."""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from app.automation import connector_actions, egress, worker
from app.automation import connector_runtime as rt
from app.core.db import SessionLocal
from tests import vendor
from tests.test_automation_engine import run_of, steps
from tests.test_shipped_connectors import DATA, Recorded, played
from tests.test_shipped_playbooks import by_name, connection, dry, errors

NAME = "MAGI analysis of a serious incident"
HOST = "magi.example.com"
SESSION = "0b8f4c1e-6f0a-4b8e-9d55-1c2f6a7e8b90"
RUN = "7d2a9e54-3c1b-4f6d-8a0e-5b9c4d3e2f11"


@pytest.fixture()
def playbook_id(admin: TestClient, monkeypatch) -> str:
    # The name resolves to a public address; nothing is sent: each test says what answers.
    monkeypatch.setattr(egress, "resolve", lambda *_args, **_kwargs: ["93.184.215.10"])
    with SessionLocal() as db:
        connector_actions.seed(db)
        db.flush()
        vendor.install_pack(db, "magi")
        db.commit()
    connection("magi", "MAGI", {"url": f"https://{HOST}"}, {"token": "magi_0a1b2c_not-a-real-key"})
    return by_name(admin)[NAME]["id"]


def incident(admin: TestClient, severity: str) -> str:
    made = admin.post("/api/incidents", json={"name": "Logon from 10.1.2.3 by mrossi", "severity": severity})
    assert made.status_code == 201, made.text
    return made.json()["id"]


def answered(**held) -> dict:
    return {
        "run_id": RUN,
        "session_id": SESSION,
        "session_url": f"https://{HOST}/sessions/{SESSION}",
        "status": "done",
        "answer": "It is **real**.",
        "withheld": False,
        "tlp": "amber_strict",
        "verdict": None,
        "verdict_confidence": None,
        "severity": None,
        "steps": 2,
        "pending": [],
        **held,
    }


def play(admin: TestClient, playbook_id: str, incident_id: str, monkeypatch, answer: dict) -> dict:
    """Turn the playbook on and let a new incident start it, against a MAGI that answers ``answer``."""
    started = {key: answer[key] for key in ("session_id", "run_id", "session_url")}
    wire = Recorded([], HOST)
    sent: list[dict] = []

    def send(policy, method, url, **kwargs):
        sent.append(kwargs.get("json"))
        body = {**started, "created": True, "autonomy": True} if method == "POST" else answer
        path = "/api/v1/integrations/nik" + ("/sessions" if method == "POST" else f"/runs/{RUN}")
        wire.exchanges = [
            {
                "request": {"method": method, "path": path, **({"json": kwargs["json"]} if method == "POST" else {})},
                "response": {"status": 201 if method == "POST" else 200, "json": body},
            }
        ]
        return wire(policy, method, url, **kwargs)

    monkeypatch.setattr(egress, "request", send)
    started_run = admin.post(
        f"/api/automation/playbooks/{playbook_id}/run", json={"objectKind": "incident", "objectId": incident_id}
    )
    assert started_run.status_code == 201, started_run.text
    worker.drain()
    run = run_of(admin, started_run.json()["id"])
    run["sent"] = sent
    return run


def done_nodes(run: dict) -> set[str]:
    return {name for name, step in steps(run).items() if step["status"] in ("done", "waiting")}


def test_a_dry_run_sends_nothing_and_walks_to_the_end(admin: TestClient, playbook_id, monkeypatch):
    def nothing(*_args, **_kwargs):
        raise AssertionError("a dry run sent a request")

    monkeypatch.setattr(egress, "request", nothing)
    run = dry(admin, playbook_id, objectKind="incident", objectId=incident(admin, "low"))
    assert run["status"] == "done", errors(run)
    assert {"analyse", "answer", "note", "verdict", "confidence", "raise", "remediate"} <= done_nodes(run)
    assert steps(run)["analyse"]["request"]["dry_run"] is True


def test_a_true_positive_raises_the_severity_and_asks_for_a_review(admin: TestClient, playbook_id, monkeypatch):
    found = incident(admin, "high")
    run = play(
        admin,
        playbook_id,
        found,
        monkeypatch,
        answered(verdict="true_positive", verdict_confidence=80, severity="critical"),
    )
    assert not errors(run), errors(run)
    assert {"note", "raise", "remediate"} <= done_nodes(run)
    # Only the id of the incident left: nothing of its name, which the data guard would hold.
    assert run["sent"][0]["incident_id"] == found and "title" not in run["sent"][0]
    held = admin.get(f"/api/incidents/{found}").json()
    assert held["severity"] == "critical"
    assert (held["verdict"], held["verdict_confidence"]) == ("true_positive", 80)
    assert held["notes"][-1]["text"].startswith("TLP:AMBER+STRICT\n")


def test_the_severity_is_never_lowered(admin: TestClient, playbook_id, monkeypatch):
    found = incident(admin, "critical")
    run = play(admin, playbook_id, found, monkeypatch, answered(verdict="true_positive", severity="low"))
    assert not errors(run), errors(run)
    assert "raise" not in done_nodes(run) and "remediate" in done_nodes(run)
    assert admin.get(f"/api/incidents/{found}").json()["severity"] == "critical"


@pytest.mark.parametrize(
    ("answer", "node"),
    [
        ({"verdict": "false_positive", "verdict_confidence": 90}, "approve"),
        ({"verdict": "false_positive", "verdict_confidence": 50}, "review"),
        ({"answer": None, "withheld": True}, "review"),
        ({"status": "failed", "answer": None}, "review"),
        # Stopped, with a verdict the session already had: nothing is decided on it.
        ({"status": "stopped", "answer": None, "verdict": "false_positive", "verdict_confidence": 99}, "review"),
    ],
)
def test_what_a_person_is_asked(admin: TestClient, playbook_id, monkeypatch, answer, node):
    run = play(admin, playbook_id, incident(admin, "high"), monkeypatch, answered(**answer))
    assert run["status"] == "waiting", errors(run)
    assert steps(run)[node]["status"] == "waiting", errors(run)


def test_a_verdict_somebody_gave_is_left_as_it_is(admin: TestClient, playbook_id, monkeypatch):
    found = incident(admin, "high")
    given = admin.patch(f"/api/incidents/{found}/fields", json={"changes": {"verdict": "undetermined"}})
    assert given.status_code == 200, given.text
    run = play(admin, playbook_id, found, monkeypatch, answered(verdict="true_positive", verdict_confidence=99))
    assert not errors(run), errors(run)
    assert "verdict" not in done_nodes(run) and "remediate" in done_nodes(run)
    assert admin.get(f"/api/incidents/{found}").json()["verdict"] == "undetermined"


def magi():
    return next(connector for _text, connector in vendor.connectors() if connector.id == "magi")


def test_a_wait_on_a_stopped_run_ends_and_says_so():
    fixture = json.loads((DATA / "magi" / "wait-for-answer.stopped.json").read_text(encoding="utf-8"))
    connection_of = json.loads((DATA / "magi" / "connection.json").read_text(encoding="utf-8"))
    assert fixture["outputs"]["status"] == "stopped" and "stopped" in fixture["outputs"]["message"]
    played(magi(), "wait-for-answer", fixture, connection_of)


def test_a_wait_on_a_failed_run_fails():
    fixture = json.loads((DATA / "magi" / "wait-for-answer.stopped.json").read_text(encoding="utf-8"))
    fixture["exchanges"][-1]["response"]["json"]["status"] = "failed"
    connection_of = json.loads((DATA / "magi" / "connection.json").read_text(encoding="utf-8"))
    with pytest.raises(rt.CommandError, match="MAGI says it failed"):
        played(magi(), "wait-for-answer", fixture, connection_of)


# --- what an argument that is empty sends ------------------------------------------------


@pytest.mark.parametrize(
    ("command", "given", "sent"),
    [
        ("start-session", {}, {}),
        ("start-session", {"model": "", "collections": [], "max_steps": ""}, {}),
        (
            "start-session",
            {"provider": "local", "model": "m1", "collections": ["Runbooks"], "max_steps": 5},
            {"provider": "local", "model": "m1", "collections": ["Runbooks"], "max_steps": 5},
        ),
        ("answer-question", {}, {}),
        ("answer-question", {"option": "", "call_id": ""}, {}),
        ("answer-question", {"option": 0, "call_id": SESSION}, {"option": 0, "call_id": SESSION}),
    ],
)
def test_an_argument_left_empty_is_not_sent(command, given, sent):
    connector = magi()
    recorded = json.loads((DATA / "magi" / f"{command}.json").read_text(encoding="utf-8"))["exchanges"][0]["response"]
    bodies: list[dict] = []

    def send(_policy, method, _url, **kwargs):
        bodies.append(kwargs["json"])
        record = {"method": method, "host": HOST, "path": "/", "status": recorded["status"]}
        content = json.dumps(recorded["json"]).encode()
        return egress.Response(recorded["status"], {"content-type": "application/json"}, content, record)

    policy = egress.Policy(mode="listed", hosts=frozenset({HOST}))
    runtime = rt.Runtime(
        connector, {"url": f"https://{HOST}"}, {"token": "magi_0a1b2c_not-a-real-key"}, policy, send=send
    )
    required = {"incident_id": "i", "question": "q", "playbook_run_id": "r", "playbook_step_id": "s", "run_id": RUN}
    declared = {argument.name for argument in connector.command(command).arguments}
    runtime.run(command, {**{key: value for key, value in required.items() if key in declared}, **given})
    optional = ("provider", "model", "collections", "max_steps", "option", "call_id")
    assert {key: bodies[0][key] for key in optional if key in bodies[0]} == sent
