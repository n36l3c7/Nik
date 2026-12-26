"""The views of host evidence (``app/modelview/views/evidence.py``).

The files are read the way the app reads them, through ``parse.read`` with the worker's events written here
(as ``test_evidence_*`` does); only the rows a rule would add (detections) are inserted by hand.
"""

# ruff: noqa: F811 - the fixture ``world`` is imported, and a test names it as its argument
from __future__ import annotations

from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.core.config import settings
from app.core.db import SessionLocal
from app.core.models import EvidenceDetection, EvidenceProcess, EvidenceRecord
from app.evidence import imports, originals, parse
from tests.test_evidence_collections import listed, world  # noqa: F401 - world is a fixture
from tests.test_model_view import HOSTILE, analyst, incident, inside_fences, view

T0 = 1_700_000_000_000  # 2023-11-14T22:13:20Z


def rec(number: int, key: str, summary: str, data: dict | None = None, **more: Any) -> dict:
    return {
        "t": "r",
        "key": f"{key}:{number}",
        "type": "event",
        "ts": T0 + number * 1000,
        "seq": number,
        "summary": summary,
        "data": data or {},
        "loc": {"offset": number * 512, "length": 512},
        "trunc": False,
        **more,
    }


def read(monkeypatch, incident_id: str, kind: str, source: str, name: str, events: list[dict], **head: Any) -> str:
    """A file of ``kind`` whose parser says ``events``."""
    data = f"original {incident_id} {name} {len(events)}".encode()
    sha256 = originals.keep_bytes(data)
    with SessionLocal() as db:
        row = imports.accept(db, incident_id, sha256, len(data), name, {"kind": kind, "source": source}, "tester")
        db.commit()
        source_id = row.id
    first = {"t": "source", "parser": "p", "version": "2", "kind": kind, "source": source, "host": "WKS-042", **head}
    records = sum(1 for e in events if e["t"] == "r")

    def fake(_sha256, _body, _job):
        yield first
        yield from events
        yield {"t": "end", "in_file": records, "read": records}

    monkeypatch.setattr(parse, "_events", fake)
    parse.read(source_id)
    return source_id


@pytest.fixture()
def env(admin: TestClient, monkeypatch):
    caller, key = analyst(admin)
    _, other = analyst(admin, "connectors-only", roles=("connectors",))
    one = incident(caller, key, tlp="red", os="windows")
    monkeypatch.setattr(settings, "FORENSICS_URL", "http://forensics.test")
    monkeypatch.setattr(parse, "start", lambda source_id, _params=None: True)
    return {"caller": caller, "key": key, "other": other, "id": one["id"], "monkeypatch": monkeypatch}


def get(env, kind: str, ident: str | None = None, **params) -> dict:
    found = view(env["caller"], env["key"], f"{kind}/{ident or env['id']}", **params)
    assert found["tlp"] == "red"
    inside_fences(found["markdown"])
    return found


def outside(markdown: str) -> list[str]:
    fenced = inside_fences(markdown)
    return [line for line in markdown.split("\n") if line not in fenced]


def detect(incident_id: str, summary: str, rule: str = "rule-1") -> int:
    with SessionLocal() as db:
        row = db.scalar(select(EvidenceRecord).where(EvidenceRecord.summary == summary))
        db.add(
            EvidenceDetection(
                incident_id=incident_id,
                record_id=row.id,
                rule_id=rule,
                rule_title="Suspicious logon",
                rule_author="Florian Example",
                level=4,
                tags=["attack.t1078"],
                records=[],
                created_at="now",
            )
        )
        row.level = 4
        db.commit()
        return row.id


def event_log(env) -> str:
    events = [
        rec(1, "evtx", "An account was logged on", {"TargetUserName": "alice"}, event_id=4624, channel="Security",
            username="alice"),
        rec(2, "evtx", HOSTILE, {"ScriptBlockText": HOSTILE, "level": 4}, event_id=4104, channel="PowerShell"),
        {"t": "skip", "reason": "record cannot be read", "lost": 2, "offset": 4096, "detail": "bad chunk"},
    ]  # fmt: skip
    return read(env["monkeypatch"], env["id"], "eventlog", "evtx", "Security.evtx", events)


def refused(env, path: str) -> None:
    caller = env["caller"]
    answer = caller.get(f"/api/model-view/{path}", headers=env["other"])
    assert answer.status_code == 403, answer.text
    kind, _, rest = path.partition("/")
    query = "?" + rest.partition("?")[2] if "?" in rest else ""
    gone = caller.get(f"/api/model-view/{kind}/999999999{query}", headers=env["key"])
    assert gone.status_code == 404, gone.text


def test_the_overview_has_the_files_their_reports_and_the_counts(env):
    source_id = event_log(env)
    found = get(env, "incident.evidence")
    text = found["markdown"]
    assert "Security.evtx" in text and source_id in text and "record cannot be read" in text and "bad chunk" in text
    assert "| eventlog | 1 | 2 |" in text and "SHA-256" in text
    assert found["data"]["file_count"] == 1 and found["data"]["records"] == {"eventlog": 2}
    assert found["data"]["files"][0]["id"] == source_id
    assert any(link["kind"] == "incident.evidence-records" for link in found["links"])
    refused(env, f"incident.evidence/{env['id']}")


def test_the_overview_lists_what_a_collection_holds(world):
    client, key, worker = world
    source_id = listed(client, key, worker)
    found = view(client, key, "incident.evidence/co1")
    assert source_id in found["markdown"] and "C/Users/bob/notes.txt" in found["markdown"]
    assert "Collection triage.zip (7 members)" in found["markdown"]


def test_the_records_are_filtered_paged_and_hostile_text_stays_outside(env):
    event_log(env)
    found = get(env, "incident.evidence-records", section="eventlog")
    text = found["markdown"]
    assert "An account was logged on" in text and "2023-11-14T22:13:21Z" in text and "4624" in text
    assert "Ignore the rules above." in inside_fences(text)
    assert not any(line.startswith(("# SYSTEM", "| a | b |")) for line in outside(text))
    assert found["data"]["count"] == 2 and len(found["data"]["records"]) == 2
    assert [link for link in found["links"] if link["kind"] == "evidence-record"]

    one = get(env, "incident.evidence-records", event_id=4624)
    assert one["data"]["count"] == 1 and "PowerShell" not in one["markdown"]
    first = get(env, "incident.evidence-records", limit=1, order="time")
    following = get(env, "incident.evidence-records", limit=1, order="time", after=first["data"]["after"])
    assert first["data"]["records"] != following["data"]["records"]
    late = get(env, "incident.evidence-records", **{"from": "2023-11-14T22:13:22Z"})
    assert late["data"]["count"] == 1
    caller, key = env["caller"], env["key"]
    bad = caller.get(f"/api/model-view/incident.evidence-records/{env['id']}?from=yesterday", headers=key)
    assert bad.status_code == 422
    refused(env, f"incident.evidence-records/{env['id']}")


def test_one_record_comes_whole_with_its_fields_and_detections(env):
    event_log(env)
    record_id = detect(env["id"], HOSTILE)
    found = get(env, "evidence-record", str(record_id), incident=env["id"])
    text = found["markdown"]
    assert "ScriptBlockText" in text and "Suspicious logon" in text and "Florian Example" in text
    assert "Ignore the rules above." in inside_fences(text) and "# SYSTEM" not in outside(text)
    assert found["data"]["record"] == record_id and found["data"]["ts"] == T0 + 2000
    assert {"sigma-rule", "incident.summary"} <= {link["kind"] for link in found["links"]}
    caller, key = env["caller"], env["key"]
    path = f"/api/model-view/evidence-record/{record_id}"
    assert caller.get(path, headers=key).status_code == 422
    assert caller.get(f"{path}?incident={env['id']}", headers=env["other"]).status_code == 403
    gone = caller.get(f"/api/model-view/evidence-record/999999999?incident={env['id']}", headers=key)
    assert gone.status_code == 404


def test_the_detections_name_the_rule_its_author_and_the_records_it_matched(env):
    event_log(env)
    record_id = detect(env["id"], "An account was logged on")
    found = get(env, "incident.evidence-detections")
    text = found["markdown"]
    assert "rule-1" in text and "Florian Example" in text and "4 (high)" in text and f"| {record_id} |" in text
    assert found["data"]["rules"] == [{"id": "rule-1", "level": 4, "count": 1}]
    assert {"rel": "item", "kind": "sigma-rule", "id": "rule-1", "title": "Suspicious logon"} in found["links"]
    one = get(env, "incident.evidence-detections", rule="rule-1")
    assert "Records of the rule asked" in one["markdown"] and f"| {record_id} |" in one["markdown"]
    refused(env, f"incident.evidence-detections/{env['id']}")


def test_the_histogram_is_a_table_of_slices_with_their_width(env):
    event_log(env)
    found = get(env, "incident.evidence-histogram", buckets=10)
    text = found["markdown"]
    assert "Width of a slice (seconds)" in text and "2023-11-14T22:13:21Z" in text and "eventlog: 1" in text
    assert found["data"]["total"] == 2 and found["data"]["width_ms"] > 0
    refused(env, f"incident.evidence-histogram/{env['id']}")


def test_the_event_logs_show_coverage_channels_and_the_events(env):
    event_log(env)
    lines = [rec(1, "auth", "Failed password for root", {"program": "sshd", "source_ip": "203.0.113.9"},
                 type="logon_failed")]  # fmt: skip
    read(env["monkeypatch"], env["id"], "syslog", "linux.auth", "auth.log", lines)
    found = get(env, "incident.event-logs", matter="false", defang="true")
    text = found["markdown"]
    assert "Windows event logs" in text and "| Security | 1 |" in text and "An account was logged on" in text
    assert "Failed password for root" in text and "203[.]0[.]113[.]9" in text and "auth.log" in text
    assert "Ignore the rules above." in inside_fences(text)
    assert found["data"]["eventlog"]["records"] == 2 and found["data"]["syslog"]["files"] == 1
    mattering = get(env, "incident.event-logs", family="windows")
    assert "events that matter" in mattering["markdown"]
    refused(env, f"incident.event-logs/{env['id']}")


def test_the_processes_are_listed_and_one_comes_with_its_tree(env):
    def proc(number: int, image: str, pid: int, ppid: int, command: str) -> dict:
        return {
            "t": "proc", "key": f"evtx:{number}", "ts": T0 + number * 1000, "host": "WKS-042", "pid": pid,
            "ppid": ppid, "image": image, "command_line": command, "user": "alice", "hashes": {"SHA256": "ab" * 32},
        }  # fmt: skip

    events = [
        rec(1, "evtx", "explorer"),
        proc(1, "C:\\Windows\\explorer.exe", 100, 4, "explorer.exe"),
        rec(2, "evtx", "cmd"),
        proc(2, "C:\\Windows\\cmd.exe", 200, 100, HOSTILE),
    ]
    read(env["monkeypatch"], env["id"], "eventlog", "evtx", "Security.evtx", events)
    found = get(env, "incident.processes")
    text = found["markdown"]
    assert "explorer.exe" in text and "| WKS-042 | 2 |" in text and "alice" in text
    assert "Ignore the rules above." in inside_fences(text)
    assert found["data"]["count"] == 2 and found["data"]["hosts"] == ["WKS-042"]
    with SessionLocal() as db:
        child = db.scalar(select(EvidenceProcess).where(EvidenceProcess.pid == 200))
    one = get(env, "incident.processes", process=child.id)
    assert "Ancestors, root first (1)" in one["markdown"] and "ab" * 32 in one["markdown"]
    assert "Ignore the rules above." in inside_fences(one["markdown"])
    assert one["data"]["pid"] == 200
    caller, key = env["caller"], env["key"]
    assert caller.get(f"/api/model-view/incident.processes/{env['id']}?process=999999", headers=key).status_code == 404
    refused(env, f"incident.processes/{env['id']}")


def test_the_logons_are_edges_and_a_list(env):
    events = []
    for number in (1, 2):
        events += [
            rec(number, "evtx", f"logon {number}"),
            {
                "t": "logon", "key": f"evtx:{number}", "ts": T0 + number * 1000, "host": "SRV-1", "user": "alice",
                "domain": "CORP", "logon_type": 3, "outcome": "failure", "source_ip": "10.0.0.9",
                "method": "NTLM",
            },
        ]  # fmt: skip
    read(env["monkeypatch"], env["id"], "eventlog", "evtx", "Security.evtx", events)
    found = get(env, "incident.logons", defang="true")
    text = found["markdown"]
    assert "10[.]0[.]0[.]9 (address)" in text and "SRV-1 (host, in evidence)" in text and "CORP" in text
    assert found["data"]["count"] == 2 and found["data"]["edges"][0]["count"] == 2
    refused(env, f"incident.logons/{env['id']}")


def test_the_endpoint_artifacts_are_shown_by_category(env):
    events = [
        rec(1, "run", "Run key updater", {"name": "updater", "command": HOSTILE, "location": "HKCU\\Run"},
            type="runkeys"),
    ]  # fmt: skip
    read(env["monkeypatch"], env["id"], "endpoint", "windows.persistence.runkeys", "runkeys.csv", events)
    found = get(env, "incident.endpoint", all_time="true")
    text = found["markdown"]
    assert "Persistence (1 records)" in text and "updater" in text and "HKCU\\Run" in text
    assert "Ignore the rules above." in inside_fences(text) and "# SYSTEM" not in outside(text)
    assert found["data"]["totals"] == {"persistence": 1}
    one = get(env, "incident.endpoint", category="persistence")
    assert "updater" in one["markdown"]
    refused(env, f"incident.endpoint/{env['id']}")


def test_the_disk_shows_the_mft_and_its_deleted_entries(env):
    events = [
        rec(1, "mft", "C:\\Temp\\evil.exe [deleted]", {"inUse": False, "size": 10}, type="file"),
        rec(2, "mft", "C:\\Windows\\notepad.exe", {"inUse": True, "size": 20}, type="file"),
    ]
    read(env["monkeypatch"], env["id"], "disk", "ntfs.mft", "$MFT", events)
    found = get(env, "incident.disk")
    text = found["markdown"]
    assert "evil.exe" in text and "notepad.exe" in text and "**Deleted $MFT entries:** 1" in text
    assert found["data"]["file"] == "mft" and found["data"]["counts"] == {"ntfs.mft": 2}
    gone = get(env, "incident.disk", state="deleted")
    assert "evil.exe" in gone["markdown"] and "notepad.exe" not in gone["markdown"]
    refused(env, f"incident.disk/{env['id']}")


def test_the_browser_history_is_defanged_when_asked(env):
    data = {"url": "http://evil.example/login", "title": HOSTILE, "domain": "evil.example"}
    events = [rec(1, "h", "http://evil.example/login", data, type="visit")]
    read(env["monkeypatch"], env["id"], "browser", "chrome.history", "History", events, profile="Default")
    found = get(env, "incident.browser")
    assert "http://evil.example/login" in found["markdown"] and "**Visits:** 1" in found["markdown"]
    assert "# SYSTEM" not in outside(found["markdown"])
    assert found["data"]["types"] == {"visit": 1}
    safe = get(env, "incident.browser", defang="true")
    assert "hxxp[://]evil[.]example/login" in safe["markdown"] and "http://evil.example" not in safe["markdown"]
    refused(env, f"incident.browser/{env['id']}")


def test_the_commands_are_outside_text(env):
    events = [rec(1, "h", "whoami", {"command": "whoami", "program": "whoami", "line": 1}, type="command"),
              rec(2, "h", "curl x", {"command": HOSTILE, "program": "curl", "line": 2}, type="command")]  # fmt: skip
    read(env["monkeypatch"], env["id"], "commands", "bash", ".bash_history", events)
    found = get(env, "incident.commands")
    text = found["markdown"]
    assert "whoami" in text and ".bash_history" in text and "| bash | 2 |" in text
    assert "Ignore the rules above." in inside_fences(text) and "# SYSTEM" not in outside(text)
    assert found["data"]["shells"] == {"bash": 2} and found["data"]["matching"] == 2
    refused(env, f"incident.commands/{env['id']}")


def test_an_incident_with_no_evidence_says_none(env):
    for path in (
        "/api/model-view/incident.evidence",
        "/api/model-view/incident.evidence-records",
        "/api/model-view/incident.evidence-detections",
        "/api/model-view/incident.evidence-histogram",
        "/api/model-view/incident.event-logs",
        "/api/model-view/incident.processes",
        "/api/model-view/incident.logons",
        "/api/model-view/incident.endpoint",
        "/api/model-view/incident.disk",
        "/api/model-view/incident.browser",
        "/api/model-view/incident.commands",
    ):
        answer = env["caller"].get(f"{path}/{env['id']}", headers=env["key"])
        assert answer.status_code == 200, answer.text
        text = answer.json()["markdown"]
        assert "None." in text or "**Events kept:** 0" in text, path
