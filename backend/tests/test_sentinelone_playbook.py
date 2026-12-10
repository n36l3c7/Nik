"""The playbook of the SentinelOne pack that fetches the browser histories of an endpoint.

It is run here for real against a console that answers what the commands ask: the agent is the one the
incident names, the files asked for are the places the browsers of its system keep their history, the
upload waits for a person, and each file of the archive becomes browser evidence under the browser and
the profile its path says.
"""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app import artifact_jobs
from app import context as incident_context
from app.automation import connector_actions, scripts, worker
from app.core.db import SessionLocal
from app.core.models import Incident
from tests import vendor
from tests.stores import zip_of
from tests.test_automation_engine import T0, incident, run_of, start, steps
from tests.test_file_actions import reading_here
from tests.test_shipped_playbooks import by_name, connection

HOST = "acme.sentinelone.net"
AGENT = "1234567890123456789"
PASSWORD = "Nik-Fetch-2026!x"
NAME = "Browser histories of an endpoint"
SQLITE = b"SQLite format 3\x00" + b"\x00" * 84
BASE = "/web/api/v2.1"


class Console:
    """What the console answers: the agent, the activity of its upload once it was asked for, the archive."""

    def __init__(self, outside, agent: dict, archive: bytes):
        self.agent, self.archive, self.asked = agent, archive, []
        outside.host(HOST, "93.184.215.40")
        outside.answers.append(self.reply)

    def reply(self, method, host, target, _headers, body):
        if host != HOST:
            return None
        path = target.split("?")[0]
        said = {"content-type": "application/json"}
        if path == f"{BASE}/agents" and method == "GET":
            return 200, said, json.dumps({"data": [self.agent], "pagination": {"totalItems": 1}}).encode()
        if path.endswith("/actions/fetch-files"):
            self.asked.append(json.loads(body)["data"])
            return 200, said, json.dumps({"data": {"success": True}}).encode()
        if path == f"{BASE}/activities":
            found = [{"id": f"88{len(self.asked)}", "agentId": AGENT}] if self.asked else []
            return 200, said, json.dumps({"data": found}).encode()
        if "/uploads/" in path:
            return 200, {"content-type": "application/zip"}, self.archive
        return None


@pytest.fixture()
def installed(admin: TestClient, outside, monkeypatch):
    """The pack installed, an instance of the connector, and the worker that reads evidence."""
    with SessionLocal() as db:
        scripts.seed(db)
        connector_actions.seed(db)
        db.flush()
        vendor.install(db)
    connection("sentinelone", "SentinelOne", {"url": f"https://{HOST}"}, {"value": "a-service-user-token"})
    reading_here(monkeypatch)
    return by_name(admin)[NAME]


def names_host(incident_id: str, agent_id: str = AGENT) -> None:
    """The incident as a SentinelOne threat makes it: its context names the endpoint and its agent."""
    with SessionLocal() as db:
        row = db.get(Incident, incident_id)
        incident_context.apply(db, row, [("Host", {"Name": "WKS-ANNA", "AgentID": agent_id})], "test")
        db.commit()


def go_on(admin: TestClient, run_id: str, now: float = T0, rounds: int = 12) -> dict:
    """Let the run go on, answering yes to whatever it asks a person."""
    for index in range(rounds):
        worker.drain(now + index * 20)
        artifact_jobs.run_due(threads=False)
        for waiting in admin.get("/api/automation/approvals").json()["approvals"]:
            assert (
                admin.post(f"/api/automation/approvals/{waiting['id']}", json={"answer": "approved"}).status_code == 200
            )
        run = run_of(admin, run_id)
        if run["status"] not in ("running", "pending", "waiting"):
            break
    return run


def errors(run: dict) -> dict:
    return {step["node"]: step.get("error") for step in run["steps"] if step.get("error")}


def test_it_comes_with_the_pack_ready_to_turn_on_and_asks_for_what_it_needs(admin: TestClient, installed):
    assert installed["enabled"] is False and installed["version"] == 1
    graph = admin.get(f"/api/automation/playbooks/{installed['id']}").json()["graph"]
    assert graph["inputs"] == [
        {"name": "password", "type": "text", "required": True},
        {"name": "agent_id", "type": "text", "required": False},
        {"name": "user", "type": "text", "required": False},
        {"name": "extra_paths", "type": "list", "required": False},
    ]
    # The console takes ten files in one request: ten places are asked for, whatever the system.
    fetch = next(node for node in graph["nodes"] if node["id"] == "fetch")
    assert len(fetch["config"]["args"]["files"]) == 10


def test_the_histories_of_a_windows_endpoint_become_browser_evidence(admin: TestClient, installed, outside):
    archive = zip_of(
        {
            "C/Users/anna/AppData/Local/Google/Chrome/User Data/Default/History": SQLITE + b"chrome",
            "C/Users/anna/AppData/Local/Microsoft/Edge/User Data/Profile 1/History": SQLITE + b"edge",
        },
        PASSWORD,
    )
    agent = {"id": AGENT, "computerName": "WKS-ANNA", "osType": "windows", "lastLoggedInUserName": "CORP\\anna"}
    console = Console(outside, agent, archive)
    incident(admin, "i1")
    names_host("i1")

    run_id = start(admin, installed["id"], objectKind="incident", objectId="i1", inputs={"password": PASSWORD})
    worker.drain(T0)
    # The agent is not told to upload anything until a person says so.
    (waiting,) = admin.get("/api/automation/approvals").json()["approvals"]
    assert console.asked == [] and steps(run_of(admin, run_id))["agent"]["status"] == "done"
    assert waiting["question"]

    run = go_on(admin, run_id)
    assert run["status"] == "done", errors(run)
    (asked,) = console.asked
    assert asked["password"] == PASSWORD and len(asked["files"]) == 10
    # The folder is the one of who logged on last, without the domain; the places are those of Windows.
    assert asked["files"][0] == r"C:\Users\anna\AppData\Local\Google\Chrome\User Data\Default\History"
    assert r"C:\Users\anna\AppData\Local\Microsoft\Edge\User Data\Profile 1\History" in asked["files"]
    assert r"C:\Users\anna\AppData\Roaming\Opera Software\Opera Stable\History" in asked["files"]
    assert all(path.startswith("C:\\Users\\anna\\AppData\\") for path in asked["files"])

    done = steps(run)
    assert done["each"]["output"]["count"] == 2 and done["each"]["output"]["failed"] == 0
    sources = admin.get("/api/incidents/i1/evidence/sources").json()["sources"]
    assert sorted((source["source"], source["profile"]) for source in sources) == [
        ("chrome.history", "Default"),
        ("edge.history", "Profile 1"),
    ]
    note = done["note"]["input"]["args"]["text"]
    assert note.startswith("Browser histories of WKS-ANNA (CORP\\anna): 2 fetched with SentinelOne, 2 added")
    # Nothing else was asked for, and the password is in nothing the run recorded.
    assert "fetch_more" not in done
    assert PASSWORD not in json.dumps([step for step in run["steps"] if step["node"] != "start"])


@pytest.mark.parametrize(
    ("system", "first", "last"),
    [
        (
            "macos",
            "/Users/anna/Library/Application Support/Google/Chrome/Default/History",
            "/Users/anna/Library/Safari/History.db",
        ),
        ("linux", "/home/anna/.config/google-chrome/Default/History", "/home/anna/.config/opera/Default/History"),
    ],
)
def test_the_places_are_those_of_the_system_of_the_agent(admin: TestClient, installed, outside, system, first, last):
    agent = {"id": AGENT, "computerName": "MAC-1", "osType": system, "lastLoggedInUserName": "someone-else"}
    console = Console(outside, agent, zip_of({"History": SQLITE}, PASSWORD))
    incident(admin, "i1")
    names_host("i1")
    # The user given is the one whose folder is read, and other paths are fetched in a request of their own.
    extra = ["/Users/anna/Library/Application Support/Firefox/Profiles/ab12cd34.default-release/places.sqlite"]
    inputs = {"password": PASSWORD, "user": "anna", "extra_paths": extra}
    run = go_on(admin, start(admin, installed["id"], objectKind="incident", objectId="i1", inputs=inputs))
    assert run["status"] == "done", errors(run)
    first_request, second_request = console.asked
    assert (first_request["files"][0], first_request["files"][-1]) == (first, last)
    assert len(first_request["files"]) == 10 and second_request["files"] == extra


def test_a_file_is_filed_under_the_browser_its_path_says(admin: TestClient, installed, outside):
    archive = zip_of(
        {
            "Users/anna/Library/Safari/History.db": SQLITE + b"safari",
            "Users/anna/Library/Application Support/Firefox/Profiles/ab12.default/places.sqlite": SQLITE + b"firefox",
            "Users/anna/Library/Application Support/BraveSoftware/Brave-Browser/Default/History": SQLITE + b"brave",
            "Users/anna/Library/Application Support/com.operasoftware.Opera/History": SQLITE + b"opera",
        },
        PASSWORD,
    )
    agent = {"id": "777", "computerName": "MAC-1", "osType": "macos", "lastLoggedInUserName": "anna"}
    Console(outside, agent, archive)
    incident(admin, "i1")
    # An incident that names no agent: the one given is used.
    inputs = {"password": PASSWORD, "agent_id": "777"}
    run = go_on(admin, start(admin, installed["id"], objectKind="incident", objectId="i1", inputs=inputs))
    assert run["status"] == "done", errors(run)
    sources = admin.get("/api/incidents/i1/evidence/sources").json()["sources"]
    assert sorted((source["source"], source["profile"]) for source in sources) == [
        ("brave.history", "Default"),
        ("firefox.places", "ab12.default"),
        ("opera.history", "com.operasoftware.Opera"),
        ("safari.history", "Safari"),
    ]


def test_without_an_agent_nothing_is_asked_of_the_console(admin: TestClient, installed, outside):
    console = Console(outside, {}, b"")
    incident(admin, "i1")
    run = go_on(
        admin, start(admin, installed["id"], objectKind="incident", objectId="i1", inputs={"password": PASSWORD})
    )
    assert run["status"] == "done", errors(run)
    done = steps(run)
    assert "agent" not in done and "fetch" not in done and console.asked == [] and outside.requests == []
    assert "names no SentinelOne agent" in done["unknown"]["input"]["args"]["text"]
    with SessionLocal() as db:
        assert db.scalars(select(Incident)).one().id == "i1"
