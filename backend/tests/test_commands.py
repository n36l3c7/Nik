"""The command line of the War Room: reading a line, running a command, reputation."""

from __future__ import annotations

import textwrap

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app import commands
from app.automation import connector_actions as ca
from app.automation import worker
from app.core.db import SessionLocal
from app.core.models import Connection, Playbook, PlaybookVersion, Run
from app.core.security import now_iso
from tests import vendor
from tests.conftest import make_key
from tests.test_automation_engine import test_actions  # noqa: F401 - a fixture
from tests.test_fields import incident
from tests.test_war_room import room

IP = "185.220.101.47"


def typed(admin: TestClient, line: str, incident_id: str = "i1", **more):
    return admin.post(f"/api/incidents/{incident_id}/war-room/command", json={"line": line, **more})


def ran(admin: TestClient, line: str, **more) -> dict:
    """Type a command, let the engine run it, and give back the entry of its result."""
    answer = typed(admin, line, **more)
    assert answer.status_code == 201, answer.text
    worker.drain()
    entries = room(admin)
    result = next(entry for entry in entries if entry["parentId"] == answer.json()["id"])
    return admin.get(f"/api/incidents/i1/war-room/{result['id']}").json()


# --------------------------------------------------------------------------- #
# Reading a line                                                              #
# --------------------------------------------------------------------------- #
def test_a_line_is_a_note_a_slash_command_or_a_command():
    assert commands.parse("  Called the user.  ") == commands.Parsed(kind="note", text="Called the user.")
    assert commands.parse("/note It was a test") == commands.Parsed(kind="slash", name="note", text="It was a test")
    assert commands.parse("/assign @anna").text == "@anna" and commands.parse("/CLOSE").name == "close"
    parsed = commands.parse('!servicenow-get-incident number=INC001 using="ServiceNow prod" raw=true extend=tmp')
    assert (parsed.kind, parsed.name, parsed.args) == ("command", "servicenow-get-incident", {"number": "INC001"})
    assert (parsed.using, parsed.raw, parsed.extend) == ("ServiceNow prod", True, "tmp")
    # A quoted value keeps its spaces; a JSON between backticks is what it says; an expression is one word.
    parsed = commands.parse(
        """!x a="two words" b='it''s' c=`{"k": [1, 2]}`"""
        """ d=${context.Mail[0].Subject} e={{ incident.name | upper }} f=1,2"""
    )
    assert parsed.args == {
        "a": "two words",
        "b": "it",
        "c": {"k": [1, 2]},
        "d": "${context.Mail[0].Subject}",
        "e": "{{ incident.name | upper }}",
        "f": "1,2",
    }
    assert parsed.positional == ["s"]  # what followed the closed quote
    assert commands.parse("!ip 185.220.101.47").positional == ["185.220.101.47"]
    assert commands.parse(r'!x a="say \"hi\""').args == {"a": 'say "hi"'}
    wrong = {
        "": "Nothing was written",
        "   ": "Nothing was written",
        "/dance": "A / command is one of: /note, /assign, /close, /task",
        "!": "After ! comes the name of a command",
        "! ip": "After ! comes the name of a command",
        '!x a="open': "A quote is not closed",
        "!x a=`{bad`": "What is between ` ` is not valid JSON",
        "!x a=${context.x": "An expression is not closed: } is missing",
        "!x a=1 a=2": '"a" is given twice',
        "!x a= b=1": '"a=" has no value',
    }
    for line, why in wrong.items():
        with pytest.raises(commands.CommandError) as caught:
            commands.parse(line)
        assert caught.value.message == why, line


# --------------------------------------------------------------------------- #
# Notes and slash commands                                                    #
# --------------------------------------------------------------------------- #
def test_plain_text_and_slash_commands(admin: TestClient):
    incident(admin)
    note = typed(admin, "Called the user.")
    assert note.status_code == 201 and note.json()["kind"] == "note"
    assert typed(admin, "/note The laptop is in the safe.").json()["body"]["text"] == "The laptop is in the safe."
    assert [n["text"] for n in admin.get("/api/incidents/i1").json()["notes"]] == [
        "Called the user.",
        "The laptop is in the safe.",
    ]
    assigned = typed(admin, "/assign @admin")
    assert assigned.status_code == 201 and assigned.json()["action"] == "assigned"
    assert admin.get("/api/incidents/i1").json()["assignee"] == "admin"
    assert room(admin)[-1]["body"]["text"] == "admin assigned the incident to admin"
    assert typed(admin, "/assign @nobody").json()["detail"] == "Owner: there is no account called nobody"
    assert (
        typed(admin, "/assign").status_code == 201 and admin.get("/api/incidents/i1").json().get("assignee", "") == ""
    )
    assert typed(admin, "/close").json() == {"action": "close"}
    assert typed(admin, "/task Call the bank").json()["action"] == "task"
    assert typed(admin, "/task").json()["detail"].startswith("/task is followed by what to do")
    assert typed(admin, "/note").json()["detail"] == "/note is followed by the note"
    assert typed(admin, "/dance").status_code == 400 and typed(admin, "x", "nope").status_code == 404

    # A viewer reads the War Room and writes nothing in it; an analyst writes and runs.
    viewer = make_key(admin, label="v", roles=["viewer"])
    for line in ("A note", "/assign @admin", "!ip 8.8.8.8"):
        refused = admin.post("/api/incidents/i1/war-room/command", headers=viewer, json={"line": line})
        assert refused.status_code == 403, line
    builder = make_key(admin, label="b", roles=["viewer", "playbooks"])
    assert admin.post("/api/incidents/i1/war-room/command", headers=builder, json={"line": "A note"}).status_code == 403
    assert (
        admin.post(
            "/api/incidents/i1/war-room/command", headers=builder, json={"line": "!test-echo text=x"}
        ).status_code
        == 201
    )


# --------------------------------------------------------------------------- #
# Commands                                                                    #
# --------------------------------------------------------------------------- #
def test_a_command_is_a_run_of_one_node_and_its_result_is_under_it(admin: TestClient):
    incident(admin, severity="high")
    detail = ran(admin, "!test-echo text=${incident.name} extra={{ incident.severity | upper }}")
    assert detail["kind"] == "result" and detail["body"]["adhoc"] is True and detail["body"]["what"] == "test.echo"
    assert detail["step"]["output"] == {"text": "Laptop of finance", "extra": "HIGH"}
    listed = room(admin, show="commands")
    assert [entry["body"]["line"] for entry in listed] == [
        "!test-echo text=${incident.name} extra={{ incident.severity | upper }}"
    ]
    assert listed[0]["author"] == "admin" and listed[0]["runId"] == detail["runId"]
    with SessionLocal() as db:
        run = db.get(Run, detail["runId"])
        assert (run.trigger["kind"], run.incident_id, run.started_by, run.status) == ("adhoc", "i1", "admin", "done")
        # It ran as the playbook of the War Room, which is never listed, opened or turned on.
        playbook = db.get(Playbook, commands.ADHOC_ID)
        assert (playbook.enabled, playbook.egress_mode, playbook.data_allow, playbook.approval_default) == (
            False,
            "listed",
            [],
            False,
        )
        assert db.scalar(select(PlaybookVersion.note).where(PlaybookVersion.playbook_id == playbook.id)).startswith(
            "!test-echo"
        )
    assert commands.ADHOC_NAME not in [p["name"] for p in admin.get("/api/automation/playbooks").json()["playbooks"]]
    assert admin.get(f"/api/automation/playbooks/{commands.ADHOC_ID}").status_code == 404
    assert (
        admin.put(f"/api/automation/playbooks/{commands.ADHOC_ID}/enabled", json={"enabled": True}).status_code == 404
    )
    assert any(e["action"] == "warroom.command" for e in admin.get("/api/audit").json()["entries"])

    # The first argument can be given without its name; a number, a list and yes/no are read as such.
    assert ran(admin, "!test-echo hello")["step"]["output"]["text"] == "hello"
    assert ran(admin, "!nik-add-tags indicators=evil.example tags=c2,phishing")["step"]["output"] == {"tagged": 1}

    def refused(line: str) -> str:
        answer = typed(admin, line)
        assert answer.status_code == 400, answer.text
        return answer.json()["detail"]

    assert refused("!no-such-thing x=1") == 'There is no command called "no-such-thing": type ! to see those there are'
    assert refused("!test-echo colour=red") == '"colour" is not an argument of this command: text, extra'
    assert refused("!test-echo") == "Needed: text="
    assert refused("!test-echo a b") == "A value with no name is the first argument: give the others as name=value"
    assert refused("!test-echo x text=y") == '"text" is given twice'
    assert refused("!test-echo text=x using=Desk") == "test-echo uses no instance: using= does not apply"
    # A command that fails says so under its line.
    failed = ran(admin, "!test-never")
    assert failed["kind"] == "error" and failed["body"]["error"] == "Refused by the other side"

    # With automation stopped nothing is started.
    admin.put("/api/automation/state", json={"enabled": False})
    assert typed(admin, "!test-echo text=x").status_code == 409
    admin.put("/api/automation/state", json={"enabled": True})


def test_a_command_that_changes_something_outside_asks_first(admin: TestClient):
    incident(admin)
    asked = typed(admin, "!test-block host=evil.example")
    assert asked.status_code == 409
    sentence = "test-block changes something outside Nik: confirm to run it"
    assert asked.json() == {
        "detail": sentence,
        "needsConfirm": True,
        "command": "test-block",
        "code": "conflict",
        "message": sentence,
        "details": {"command": "test-block", "needsConfirm": True},
    }
    assert room(admin) == []  # nothing was written, nothing ran
    done = ran(admin, "!test-block host=evil.example", confirm=True)
    assert done["step"]["output"] == {"blocked": "evil.example"}


DESK = textwrap.dedent(
    """\
    name: Acme Desk
    id: acme-desk
    version: 1
    configuration:
      - { name: url, type: url, required: true }
      - { name: credentials, type: basic }
    base_url: "{{ config.url }}"
    commands:
      - name: get-ticket
        arguments:
          - { name: number, type: text, required: true }
          - { name: full, type: bool }
        request: { method: GET, path: "/tickets/{{ args.number }}", query: { full: "{{ args.full }}" } }
        outputs: { state: "{{ response.state }}" }
        context:
          - path: Ticket
            value: { ID: "{{ response.id }}", Number: "{{ args.number }}", Status: "{{ response.state }}" }
      - name: check-ip
        reputation: ip
        arguments: [{ name: address, type: text, required: true }]
        request: { method: GET, path: "/intel/{{ args.address }}" }
        outputs: { verdict: "{{ response.verdict }}", summary: "{{ response.note }}" }
    """
)


@pytest.fixture()
def desk(admin: TestClient, outside):
    outside.host("desk.example.com", "93.184.215.20")
    outside.host("desk2.example.com", "93.184.215.21")
    with SessionLocal() as db:
        ca.install(db, DESK, "admin")
        for index, (name, host) in enumerate((("Desk", "desk.example.com"), ("Desk test", "desk2.example.com"))):
            row = Connection(
                id=f"{index}" * 32,
                name=name,
                connector_id="acme-desk",
                config={"url": f"https://{host}"},
                created_at=now_iso(),
                updated_at=now_iso(),
            )
            ca.store_secrets(row, {"username": "svc", "password": "s3cret-pass"})
            db.add(row)
        db.commit()
    return outside


def test_a_command_of_a_connector_names_its_connection_and_writes_to_the_context(admin: TestClient, desk):
    incident(admin)
    desk.answer("desk.example.com", 200, {"id": "t-9", "state": "open"}, path="/tickets/T-9")
    # A connector id may hold a dash; with two connections, which one is asked.
    # An instance that is off is not one a command can use.
    with SessionLocal() as db:
        for row in db.scalars(select(Connection)):
            row.enabled = row.name != "Desk test"
        db.commit()
    refused = typed(admin, '!acme-desk-get-ticket number=T-1 using="Desk test"').json()["detail"]
    assert refused.startswith("There is no such instance")
    with SessionLocal() as db:
        for row in db.scalars(select(Connection)):
            row.enabled = True
        db.commit()
    which = typed(admin, "!acme-desk-get-ticket number=T-9")
    assert which.json()["detail"] == 'Which connection? using="Desk" or using="Desk test"'
    assert typed(admin, "!acme-desk-get-ticket number=T-9 using=Nope").json()["detail"] == (
        "There is no such instance: Desk, Desk test"
    )
    detail = ran(admin, "!acme-desk-get-ticket T-9 full=yes using=desk")
    assert detail["author"] == "connector:acme-desk" and detail["step"]["output"] == {"state": "open"}
    assert detail["step"]["request"]["connection"] == "Desk" and "full=true" in str(desk.requests[-1]["path"])
    assert "written to the context: Ticket:t-9" in detail["step"]["log"]
    context = admin.get("/api/incidents/i1/context").json()
    assert context["context"]["Ticket"] == [{"ID": "t-9", "Number": "T-9", "Status": "open"}]
    assert context["provenance"]["Ticket:t-9"]["source"] == "connector:acme-desk"

    # extend= keeps the result out of the context.
    desk.answer("desk.example.com", 200, {"id": "t-10", "state": "new"}, path="/tickets/T-10")
    kept = ran(admin, "!acme-desk-get-ticket number=T-10 using=Desk extend=tmp")
    assert kept["step"]["output"] == {"state": "new"} and "written to the context" not in (kept["step"]["log"] or "")
    assert len(admin.get("/api/incidents/i1/context").json()["context"]["Ticket"]) == 1

    # The library, as the command line completes it.
    listed = admin.get("/api/automation/catalog?prefix=acme").json()["commands"]
    assert [item["name"] for item in listed] == ["acme-desk-check-ip", "acme-desk-get-ticket"]
    assert listed[1]["needsConnection"] is True and listed[1]["arguments"][0]["name"] == "number"
    every = {item["name"] for item in admin.get("/api/automation/catalog").json()["commands"]}
    assert {"ip", "domain", "url", "file", "email", "nik-add-note", "test-echo"} <= every
    assert "nik-reputation" not in every and not any(name.startswith("flow") for name in every)


def test_a_reputation_command_asks_the_sources_that_are_on_and_counts_what_is_known(admin: TestClient, desk):
    incident(admin)
    # Another source answered before, and its answer stands; Acme Desk has a command that judges an
    # address, and two instances: it is asked through the oldest that is on.
    with SessionLocal() as db:
        vendor.said(db, "virustotal", "ip", IP, "malicious", "7 engines")
    desk.answer("desk.example.com", 200, {"verdict": "Suspicious", "note": "seen twice"}, path=f"/intel/{IP}")
    desk.answer("desk2.example.com", 500, {}, path=f"/intel/{IP}")
    detail = ran(admin, f"!ip {IP}")
    out = detail["step"]["output"]
    assert (out["kind"], out["value"], out["verdict"]) == ("ip", IP, "malicious") and out["score"] >= 50
    by_source = {item["source"]: item for item in out["sources"]}
    assert by_source["Acme Desk"] == {"source": "Acme Desk", "verdict": "suspicious", "summary": "seen twice"}
    assert any(item["verdict"] == "malicious" and item["summary"] == "7 engines" for item in out["sources"])
    assert out["skipped"] == [] and [request["host"] for request in desk.requests] == ["desk.example.com"]
    # One verdict for the indicator, in the context of the incident.
    context = admin.get("/api/incidents/i1/context").json()["context"]
    assert context["IP"] == [{"Address": IP, "Verdict": "malicious", "Score": out["score"]}]

    # What was looked up is an indicator of the incident from then on, once.
    def held():
        return {(i["type"], i["value"]): i for i in admin.get("/api/incidents/i1/iocs").json()["iocs"]}

    assert held()[("ip", IP)]["sources"] == ["warroom"]
    again = typed(admin, f"!ip {IP}")
    assert again.status_code == 201 and "indicator" not in again.json()
    worker.drain()
    assert held()[("ip", IP)]["count"] == 1
    added = typed(admin, "!url https://Evil.example.net/a?b=1")
    assert added.json()["indicator"] == {"type": "url", "value": "https://Evil.example.net/a?b=1"}
    worker.drain()
    assert ("url", "https://Evil.example.net/a?b=1") in held() and ("domain", "evil.example.net") in held()
    hashed = typed(admin, "!file " + "AB" * 16)
    assert hashed.json()["indicator"] == {"type": "md5", "value": "ab" * 16}
    worker.drain()
    # What is not an indicator, or is written with an expression, adds nothing.
    for line in ("!domain not_a_domain", "!file invoice.exe", "!ip {{ incident.host }}"):
        assert "indicator" not in typed(admin, line).json(), line
    worker.drain()
    doc = admin.get("/api/incidents/i1").json()
    assert [(e["type"], e["source"], e["by"]) for e in doc["data"]["iocs"]["manual"]] == [
        ("ip", "warroom", "admin"),
        ("url", "warroom", "admin"),
        ("md5", "warroom", "admin"),
    ]

    # An address of the inside is never sent, to Nik's sources or to a connector.
    sent = len(desk.requests)
    inside = ran(admin, "!ip 10.1.2.3")["step"]["output"]
    assert inside["verdict"] == "" and len(desk.requests) == sent
    assert [item["source"] for item in inside["skipped"]] == ["reputation sources"]
    # A source that gives no answer is among those that were not asked, with what it said.
    silent = ran(admin, "!ip 185.220.101.99")["step"]["output"]
    assert [item["source"] for item in silent["skipped"]] == ["Acme Desk"] and silent["skipped"][0]["reason"]

    # A file is told by its hash; what is not an indicator of the kind is said.
    assert ran(admin, "!file " + "a" * 64)["step"]["output"]["kind"] == "sha256"
    assert ran(admin, "!file invoice.exe")["body"]["error"] == "That is not a file hash (MD5, SHA-1 or SHA-256)"
    assert ran(admin, "!domain not_a_domain")["body"]["error"].startswith("That is not a domain")
    assert typed(admin, "!ip").json()["detail"] == "!ip takes one value: !ip <what to look up>"
    # The value by its name, as the list of commands gives the argument, is the same command.
    for line in ("!ip value=8.8.8.8", '!IP value="8.8.8.8"'):
        with SessionLocal() as db:
            target = commands.resolve(db, commands.parse(line))
        assert target.title == "ip 8.8.8.8" and target.lookup == ("ip", "8.8.8.8"), line
        assert target.node["config"]["args"] == {"kind": "ip", "value": "8.8.8.8"}, line
    for line in ("!ip value=8.8.8.8 9.9.9.9", "!ip ip=8.8.8.8", "!ip value=8.8.8.8 kind=url", '!ip value=""'):
        assert typed(admin, line).json()["detail"] == "!ip takes one value: !ip <what to look up>", line
    assert typed(admin, "!ip 8.8.8.8 extra=1").status_code == 400


# --------------------------------------------------------------------------- #
# Queries: the read commands of the connected systems                         #
# --------------------------------------------------------------------------- #
WALL = textwrap.dedent(
    """\
    name: Acme Wall
    id: acme-wall
    version: 1
    configuration:
      - { name: url, type: url, required: true }
      - { name: credentials, type: basic }
    base_url: "{{ config.url }}"
    commands:
      - name: get-rule
        description: One rule of the firewall.
        arguments: [{ name: id, type: text, required: true }]
        request: { method: GET, path: "/rules/{{ args.id }}" }
      - name: block-host
        description: Block a host on the firewall.
        changes_outside: true
        arguments: [{ name: host, type: text, required: true }]
        request: { method: POST, path: "/blocks", json: { host: "{{ args.host }}" } }
    """
)


def _wall(on: bool = True) -> None:
    with SessionLocal() as db:
        ca.install(db, WALL, "admin")
        row = Connection(
            id="9" * 32,
            name="Wall",
            connector_id="acme-wall",
            config={"url": "https://desk.example.com"},
            enabled=on,
            created_at=now_iso(),
            updated_at=now_iso(),
        )
        ca.store_secrets(row, {"username": "svc", "password": "s3cret-pass"})
        db.add(row)
        for other in db.scalars(select(Connection).where(Connection.name == "Desk test")):
            other.enabled = False  # one instance of the desk, so that no command asks which
        db.commit()


def test_a_query_runs_a_read_command_of_a_connector_and_gives_what_it_read(admin: TestClient, desk, monkeypatch):
    from app import playground

    _wall()
    desk.answer("desk.example.com", 200, {"id": "t-9", "state": "open"}, path="/tickets/T-9")
    # The worker is another process: here it works while the answer waits.
    monkeypatch.setattr(playground.time, "sleep", lambda _seconds: worker.drain())
    answer = admin.post("/api/playground/query", json={"line": "!acme-desk-get-ticket number=T-9"})
    assert answer.status_code == 200, answer.text
    got = answer.json()
    assert (got["command"], got["status"], got["error"]) == ("acme-desk-get-ticket", "done", None)
    assert got["output"]["state"] == "open"
    # It is a run like any other, written in the caller's Playground and in the audit log.
    assert admin.get(f"/api/automation/runs/{got['runId']}").json()["status"] == "done"
    assert [entry["kind"] for entry in admin.get("/api/playground").json()["entries"]] == ["command", "result"]
    audit = admin.get("/api/audit", params={"q": "action:playground.query"}).json()["entries"]
    assert len(audit) == 1 and "acme-desk-get-ticket" in audit[0]["details"]

    # A command that fails says why; one that is slower than the wait is followed by its run.
    failed = admin.post("/api/playground/query", json={"line": "!acme-desk-get-ticket number=T-404"}).json()
    assert failed["status"] == "failed" and failed["error"] and failed["output"] is None
    monkeypatch.setattr(playground.time, "sleep", lambda _seconds: None)
    slow = admin.post("/api/playground/query", json={"line": "!acme-desk-get-ticket number=T-9", "wait": 0})
    assert slow.status_code == 200 and slow.json()["status"] == "running" and slow.json()["output"] is None
    worker.drain()
    assert admin.get(f"/api/automation/runs/{slow.json()['runId']}").json()["status"] == "done"


def test_a_query_never_changes_anything_and_runs_no_code(admin: TestClient, desk):
    _wall()
    sent = len(desk.requests)
    runs = lambda: len(admin.get("/api/automation/runs").json()["runs"])  # noqa: E731
    before = runs()
    for line, why in (
        ("!acme-wall-block-host host=evil.example", "changes something outside Nik: a query only reads"),
        ("!test-block host=evil.example", "is not a read command of a connector"),
        ("!test-echo text=hello", "is not a read command of a connector"),
        ('!nik-add-note text="written by a query"', "is not a read command of a connector"),
    ):
        refused = admin.post("/api/playground/query", json={"line": line})
        assert refused.status_code == 403 and why in refused.json()["detail"], line
    # Sending ``confirm`` does not open it: the body knows no such thing.
    pushed = admin.post(
        "/api/playground/query", json={"line": "!acme-wall-block-host host=evil.example", "confirm": True}
    )
    assert pushed.status_code == 403
    for line in ("a note to myself", "/note hello", "/close", "!no-such-command", "!acme-wall-get-rule colour=red"):
        assert admin.post("/api/playground/query", json={"line": line}).status_code == 400, line
    worker.drain()
    assert runs() == before and len(desk.requests) == sent and admin.get("/api/playground").json()["entries"] == []

    # Who may not run automations may not query, and automation that is stopped runs nothing.
    viewer = make_key(admin, label="viewer", roles=["viewer"])
    with TestClient(admin.app) as other:
        assert other.post("/api/playground/query", headers=viewer, json={"line": "!ip 8.8.8.8"}).status_code == 403
        assert other.get("/api/playground/queries", headers=viewer).status_code == 403
    admin.put("/api/automation/state", json={"enabled": False})
    assert admin.post("/api/playground/query", json={"line": "!acme-wall-get-rule id=1"}).status_code == 409
    admin.put("/api/automation/state", json={"enabled": True})


def test_a_script_is_code_and_is_never_a_query(admin: TestClient, sandbox):
    from tests.test_automation_scripts import make_script

    make_script(admin, "LookAround")
    refused = admin.post("/api/playground/query", json={"line": "!LookAround n=2"})
    assert refused.status_code == 403 and "is not a read command" in refused.json()["detail"]
    assert admin.get("/api/playground").json()["entries"] == []
    assert "LookAround" not in str(admin.get("/api/playground/queries").json())


def test_the_read_commands_listed_are_those_that_can_run_now(admin: TestClient, desk):
    _wall()
    listed = admin.get("/api/playground/queries").json()
    systems = {item["system"]: item["commands"] for item in listed["systems"]}
    assert systems["Acme Wall"] == ["acme-wall-get-rule"]  # not the one that blocks
    assert "acme-desk-get-ticket" in systems["Acme Desk"] and "ip" in systems["Reputation"]
    assert "Scripts" not in systems and "Test" not in systems
    assert listed["total"] == sum(len(names) for names in systems.values())

    found = admin.get("/api/playground/queries", params={"about": "wall rule"}).json()
    assert found["total"] == 1 and found["more"] == 0
    assert found["commands"][0] == {
        "name": "acme-wall-get-rule",
        "system": "Acme Wall",
        "description": "One rule of the firewall.",
        "arguments": found["commands"][0]["arguments"],
        "line": "!acme-wall-get-rule id=…",
    }
    assert found["commands"][0]["arguments"][0]["name"] == "id"
    assert admin.get("/api/playground/queries", params={"about": "block"}).json()["commands"] == []

    # A connector with no instance that is on has nothing to ask.
    with SessionLocal() as db:
        db.get(Connection, "9" * 32).enabled = False
        db.commit()
    assert "Acme Wall" not in {item["system"] for item in admin.get("/api/playground/queries").json()["systems"]}


def _guard(client: TestClient) -> dict:
    return {item["id"]: item["open"] for item in client.get("/api/playground/guard").json()["guard"]}


def test_a_command_that_carries_an_address_is_held_until_an_admin_opens_the_class(admin: TestClient, desk, monkeypatch):
    from app import playground

    _wall()
    desk.answer("desk.example.com", 200, {"id": "r-1", "action": "allow"})
    monkeypatch.setattr(playground.time, "sleep", lambda _seconds: worker.drain())
    line = {"line": "!acme-wall-get-rule id=anna.bianchi@example.org"}

    # Nothing is open on a server where nobody opened it, and what is whole is not offered at all.
    assert _guard(admin) == {
        "incident_text": False,
        "email_address": False,
        "subject": False,
        "private_value": False,
        "allowlisted": False,
        "attachment_name": False,
        "script_output": False,
    }
    held = admin.post("/api/playground/query", json=line).json()
    assert held["status"] == "failed" and held["output"] is None
    assert held["error"].startswith("Held back: 1 × e-mail addresses. A command may not send them: an admin can open")
    assert desk.requests == []

    # Opening asks twice, and the name typed is the name of the class as it is written.
    for body in (
        {"class": "email_address"},
        {"class": "email_address", "acknowledged": True, "confirmName": "e-mail addresses"},
        {"class": "email_address", "acknowledged": False, "confirmName": "E-mail addresses"},
    ):
        refused = admin.put("/api/playground/guard", json=body)
        assert refused.status_code == 400 and "Confirm by ticking the box" in refused.json()["detail"], body
    # A whole message, a file, a sample and TLP:RED data are no command's to send, whatever is confirmed.
    for name, label in (("mail_body", "E-mail bodies"), ("attachment", "Attachments"), ("sample", "Samples")):
        refused = admin.put("/api/playground/guard", json={"class": name, "acknowledged": True, "confirmName": label})
        assert refused.status_code == 400 and "cannot be opened for the commands" in refused.json()["detail"], name
    refused = admin.put(
        "/api/playground/guard", json={"class": "tlp_red", "acknowledged": True, "confirmName": "TLP:RED data"}
    )
    assert refused.status_code == 400
    assert not any(_guard(admin).values()) and desk.requests == []

    check = {"acknowledged": True, "confirmName": "E-mail addresses"}
    opened = admin.put("/api/playground/guard", json={"class": "email_address", **check})
    assert opened.status_code == 200, opened.text
    assert {item["id"] for item in opened.json()["guard"] if item["open"]} == {"email_address"}
    # Opening it again writes nothing more.
    assert admin.put("/api/playground/guard", json={"class": "email_address", **check}).status_code == 200
    audit = admin.get("/api/audit", params={"q": "action:commands.guard.open"}).json()["entries"]
    assert [entry["details"] for entry in audit] == [
        "Commands may send e-mail addresses wherever a command reaches: 2 instances that are on (Desk, Wall),"
        " 0 hosts every playbook may reach (none), and what is turned on or listed later"
    ]

    sent = admin.post("/api/playground/query", json=line).json()
    assert (sent["status"], sent["error"]) == ("done", None)
    assert len(desk.requests) == 1
    # Only that class left: an address of the inside of the network is held as before.
    inside = admin.post("/api/playground/query", json={"line": "!acme-wall-get-rule id=10.1.2.3"}).json()
    assert inside["status"] == "failed" and inside["error"].startswith("Held back: 1 × internal names and addresses.")

    # Closed again, with no check to pass: the same line is held.
    closed = admin.put("/api/playground/guard", json={"class": "email_address", "allow": False})
    assert closed.status_code == 200 and not any(_guard(admin).values())
    audit = admin.get("/api/audit", params={"q": "action:commands.guard.close"}).json()["entries"]
    assert [entry["details"] for entry in audit] == ["Commands may no longer send e-mail addresses"]
    assert admin.post("/api/playground/query", json=line).json()["status"] == "failed"
    assert len(desk.requests) == 1


def test_what_is_opened_for_the_commands_opens_nothing_in_a_playbook(admin: TestClient):
    opened = admin.put(
        "/api/playground/guard",
        json={"class": "email_address", "acknowledged": True, "confirmName": "E-mail addresses"},
    )
    assert opened.status_code == 200
    # The commands run as a playbook nobody lists, opens or edits: it is still not one to reach by its id.
    assert admin.get("/api/automation/playbooks/adhoc").status_code == 404
    assert (
        admin.put("/api/automation/playbooks/adhoc/data-allow", json={"class": "subject", "allow": False}).status_code
        == 404
    )
    for playbook in admin.get("/api/automation/playbooks").json()["playbooks"]:
        assert playbook["id"] != "adhoc" and not playbook.get("dataAllow")


def test_the_playbook_the_commands_run_as_is_run_by_nothing_else(admin: TestClient):
    from app import bulk, bulk_incidents

    check = {"class": "email_address", "acknowledged": True, "confirmName": "E-mail addresses"}
    assert admin.put("/api/playground/guard", json=check).status_code == 200
    # A check in bulk cannot start it by its id, whatever it holds.
    with SessionLocal() as db:
        with pytest.raises(bulk.BulkError) as refused:
            bulk_incidents._clean_playbook(db, {"playbook": "adhoc"}, None)
    assert refused.value.status == 404


def test_a_held_command_does_not_promise_what_cannot_be_opened():
    from app.automation import guard

    openable = guard.Decision(classes=frozenset({"email_address"}), held=frozenset({"email_address"}))
    assert openable.sentence(commands=True).endswith("an admin can open them in Settings, Automation, Network and data")
    whole = guard.Decision(classes=frozenset({"attachment"}), held=frozenset({"attachment", "email_address"}))
    said = whole.sentence(commands=True)
    assert "an admin can open" not in said and said.endswith("are a playbook's to send")
    assert whole.sentence().endswith("This playbook may not send them: an admin can open them for it")


def test_a_class_is_opened_and_closed_under_the_lock_of_its_row(admin: TestClient):
    """Each list of opened classes is read and written whole. The tests run on SQLite, which has no
    row locks and takes the writers one at a time itself: what is checked here is that each route
    asks for the lock (``FOR UPDATE``) on the row it is about to write, before it reads the list."""
    from sqlalchemy import event
    from sqlalchemy.orm import Session

    locked: list[str] = []

    def seen(state):
        if state.is_select and getattr(state.statement, "_for_update_arg", None) is not None:
            locked.extend(table.name for table in state.statement.froms)

    made = admin.post("/api/automation/playbooks", json={"name": "Sends"})
    assert made.status_code == 201, made.text
    playbook = made.json()["id"]
    # The row of the settings and the playbook the commands run as exist before they are locked.
    assert admin.put("/api/settings", json={"iocAllowlist": []}).status_code == 200
    assert (
        admin.post("/api/playground/command", json={"line": "a note to make the commands' playbook"}).status_code < 300
    )

    event.listen(Session, "do_orm_execute", seen)
    try:
        for path, body, table in (
            ("/api/playground/guard", {"class": "email_address", "confirmName": "E-mail addresses"}, "playbooks"),
            (
                f"/api/automation/playbooks/{playbook}/data-allow",
                {"class": "subject", "confirmName": "Sends"},
                "playbooks",
            ),
            ("/api/enrichment/guard", {"class": "email_address", "confirmName": "E-mail addresses"}, "settings"),
            ("/api/settings", {"iocAllowlist": ["example.org"]}, "settings"),
        ):
            locked.clear()
            answer = admin.put(path, json={**body, "acknowledged": True})
            assert answer.status_code == 200, (path, answer.text)
            assert table in locked, path
    finally:
        event.remove(Session, "do_orm_execute", seen)
