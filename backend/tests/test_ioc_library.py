"""The Indicators page: reading pastes and files, lists, export, feed, bulk check, alerts."""

from __future__ import annotations

import base64
import csv
import io
import json
import re
import time
from urllib.parse import urlsplit

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app import ioc_library as lib
from app.automation import instance_keys
from app.core.db import SessionLocal
from app.core.models import Connection
from app.enrichment import service
from tests import vendor
from tests.conftest import make_key

IP = "185.220.101.47"
SHA = "a" * 64


@pytest.fixture()
def fake_http(admin: TestClient, outside):
    """Two sources that are on, Shodan and GreyNoise (neither needs a key), and what they answer:
    ``answers[address of the vendor] = (status, body)``. ``calls`` is every request that left."""
    with SessionLocal() as db:
        vendor.source(db, "shodan")
        vendor.source(db, "greynoise")
    for host in ("internetdb.shodan.io", "api.greynoise.io"):
        outside.host(host)

    class Answers(dict):
        def __setitem__(self, address, answer):
            super().__setitem__(address, answer)
            outside.answer(urlsplit(address).hostname, answer[0], json=answer[1])

    return Answers(), outside.requests


def _held_by_document(command):
    """The indicators of a command line, as the document holds them now (data.iocs.manual):
    host evidence is moved to tables on write, and its indicators are only found ones."""
    import ipaddress
    from urllib.parse import urlsplit

    out = []
    for link in re.findall(r"https?://[^\s;]+", command):
        out.append({"type": "url", "value": link, "source": "manual", "time": 1})
        host = urlsplit(link).hostname or ""
        try:
            ipaddress.ip_address(host)
            kind = "ip"
        except ValueError:
            kind = "domain"
        out.append({"type": kind, "value": host, "source": "manual", "time": 1})
    return out


def _incident(client, incident_id, command, tlp=None):
    doc = {
        "id": incident_id,
        "name": incident_id,
        "data": {"iocs": {"manual": _held_by_document(command)}},
    }
    if tlp:
        doc["report"] = {"tlp": tlp}
    assert client.post("/api/incidents", json=doc).status_code == 201


PASTE = f"""185.220.101[.]47
hxxps://cdn-update[.]top/get.php?id=7
login-microsoftonline.support
{SHA}
10.12.0.4
billing[@]invoice-portal.co
not an indicator
185.220.101.47
"""


def test_a_paste_is_read_defanged_values_included():
    parsed = lib.parse(PASTE)
    assert parsed["format"] == "text"
    assert [(i["type"], i["value"]) for i in parsed["items"]] == [
        ("ip", IP),
        ("url", "https://cdn-update.top/get.php?id=7"),
        ("domain", "login-microsoftonline.support"),
        ("sha256", SHA),
        ("ip", "10.12.0.4"),
        ("email", "billing@invoice-portal.co"),
    ]
    assert parsed["repeated"] == 1 and parsed["unrecognised"] == ["not an indicator"]
    assert lib.detect("hxxp://evil[.]example/a") == ("url", "http://evil.example/a")
    assert lib.detect("nothing here") is None
    assert lib.defang("url", "https://a.b/c") == "hxxps://a[.]b/c" and lib.defang("sha256", SHA) == SHA


def test_files_are_recognised_by_what_they_hold():
    table = "type,value,tags,note\nip,185.220.101.47,c2;tor,exit node\n,evil.example.org,,\n"
    parsed = lib.parse(table)
    assert parsed["format"] == "csv"
    assert parsed["items"][0] == {"type": "ip", "value": IP, "tags": ["c2", "tor"], "note": "exit node"}
    assert parsed["items"][1] == {"type": "domain", "value": "evil.example.org"}

    stix = {
        "type": "bundle",
        "objects": [
            {"type": "indicator", "pattern": "[ipv4-addr:value = '185.220.101.47']", "labels": ["c2"]},
            {"type": "indicator", "pattern": f"[file:hashes.'SHA-256' = '{SHA}']"},
            {"type": "identity", "name": "x"},
        ],
    }
    parsed = lib.parse(json.dumps(stix))
    assert parsed["format"] == "stix"
    assert [(i["type"], i["value"]) for i in parsed["items"]] == [("ip", IP), ("sha256", SHA)]

    misp = {"Event": {"info": "Campaign X", "Attribute": [{"type": "ip-dst", "value": IP, "comment": "c2"}]}}
    parsed = lib.parse(json.dumps(misp))
    assert parsed["format"] == "misp" and parsed["lists"] == ["Campaign X"]
    assert parsed["items"] == [{"type": "ip", "value": IP, "note": "c2"}]


def test_indicators_are_added_one_by_one_and_grouped_in_a_list_only_when_asked(admin: TestClient):
    preview = admin.post("/api/iocs/parse", json={"text": PASTE}).json()
    assert preview["summary"] == {
        "new": 6,
        "known": 0,
        "repeated": 1,
        "neverSent": 2,  # the private address and the e-mail address
        "unrecognised": 1,
        "types": {"ip": 2, "url": 1, "domain": 1, "sha256": 1, "email": 1},
    }
    assert admin.get("/api/iocs").json()["total"] == 0  # reading saves nothing

    added = admin.post("/api/iocs", json={"text": PASTE, "tags": ["Phishing"]})
    assert added.status_code == 201, added.text
    assert added.json()["added"] == 6 and added.json()["list"] is None
    assert admin.get("/api/iocs/lists").json()["lists"] == []

    one = admin.post("/api/iocs", json={"items": [{"value": "hxxp://evil[.]example/a", "note": "landing"}]})
    assert one.status_code == 201 and one.json()["added"] == 1
    assert admin.post("/api/iocs", json={"items": [{"value": "nothing"}]}).status_code == 422

    body = admin.get("/api/iocs").json()
    assert body["total"] == 7 and body["counts"]["added"] == 7 and body["counts"]["unchecked"] == 7
    row = next(r for r in body["iocs"] if r["value"] == IP)
    assert row["origin"] == "manual" and row["tags"] == ["phishing"] and row["removable"] and row["lists"] == []
    assert next(r for r in body["iocs"] if r["value"] == "10.12.0.4")["neverSent"]
    assert [r["value"] for r in admin.get("/api/iocs?q=landing").json()["iocs"]] == ["http://evil.example/a"]
    assert admin.get("/api/iocs?type=ip&sort=value&dir=desc").json()["iocs"][0]["value"] == IP


def test_an_indicator_already_known_goes_in_both_lists(admin: TestClient):
    first = admin.post("/api/iocs", json={"text": f"{IP}\nevil.example.org", "list": {"name": "Wave A"}}).json()
    assert first["listed"] == 2 and first["list"]["name"] == "Wave A"
    second = admin.post("/api/iocs", json={"text": f"{IP}\nother.example.org", "list": {"name": "Wave B"}}).json()
    assert second["added"] == 1 and second["existing"] == 1 and second["listed"] == 2

    row = next(r for r in admin.get("/api/iocs").json()["iocs"] if r["value"] == IP)
    assert sorted(entry["name"] for entry in row["lists"]) == ["Wave A", "Wave B"]
    lists = {entry["name"]: entry for entry in admin.get("/api/iocs/lists").json()["lists"]}
    assert lists["Wave A"]["count"] == 2 and lists["Wave B"]["count"] == 2
    assert admin.post("/api/iocs/lists", json={"name": "wave a"}).status_code == 409

    # Out of a list is not out of the library.
    wave_a = lists["Wave A"]["id"]
    gone = admin.post(f"/api/iocs/lists/{wave_a}/items/remove", json={"items": [{"type": "ip", "value": IP}]})
    assert gone.json() == {"removed": 1}
    assert admin.get(f"/api/iocs?list={wave_a}").json()["total"] == 1
    assert admin.get("/api/iocs").json()["total"] == 3


def test_an_indicator_of_an_incident_stays_when_removed(admin: TestClient):
    _incident(admin, "inc1", f"curl http://{IP}/gate.php")
    admin.post("/api/iocs", json={"text": f"{IP}\nevil.example.org"})
    rows = {r["value"]: r for r in admin.get("/api/iocs").json()["iocs"]}
    assert rows[IP]["origin"] == "incident" and rows[IP]["incidents"] == 1
    assert rows["evil.example.org"]["origin"] == "manual"

    removed = admin.post(
        "/api/iocs/remove",
        json={"items": [{"type": "ip", "value": IP}, {"type": "domain", "value": "evil.example.org"}]},
    )
    assert removed.json() == {"removed": 1, "kept": 1}
    values = [r["value"] for r in admin.get("/api/iocs").json()["iocs"]]
    assert IP in values and "evil.example.org" not in values


def test_tags_note_tlp_and_expiry(admin: TestClient):
    admin.post("/api/iocs", json={"items": [{"type": "domain", "value": "evil.example.org", "expires": "2020-01-01"}]})
    row = admin.get("/api/iocs").json()["iocs"][0]
    assert row["expired"] and row["expires"] == "2020-01-01"
    assert admin.get("/api/iocs?expired=false").json()["total"] == 0

    edited = admin.patch(
        "/api/iocs/item",
        json={
            "type": "domain",
            "value": "evil.example.org",
            "tags": ["C2", "c2"],
            "note": "n",
            "tlp": "red",
            "clearExpires": True,
        },
    )
    assert edited.status_code == 200, edited.text
    assert edited.json()["tags"] == ["c2"] and edited.json()["tlp"] == "red" and not edited.json()["expired"]
    assert "TLP:RED" in edited.json()["neverSent"]
    bad = admin.patch("/api/iocs/item", json={"type": "domain", "value": "evil.example.org", "expires": "soon"})
    assert bad.status_code == 422
    assert admin.patch("/api/iocs/item", json={"type": "ip", "value": "8.8.8.8", "note": "x"}).status_code == 404
    with SessionLocal() as db:
        assert "TLP:RED" in service.blocked(db, "domain", "evil.example.org", lib.Allowlist([]))


def test_export_with_chosen_fields_and_formats(admin: TestClient, fake_http):
    listed = admin.post(
        "/api/iocs",
        json={"text": f"{IP}\nhttps://evil.example.org/a\n{SHA}", "tags": ["wave"], "list": {"name": "Wave A"}},
    ).json()["list"]
    scope = {"list": listed["id"]}

    default = admin.post("/api/iocs/export", json={"scope": scope})
    assert default.headers["content-disposition"] == 'attachment; filename="wave-a.csv"'
    rows = list(csv.reader(io.StringIO(default.text)))
    assert rows[0] == ["type", "value", "verdict", "score", "tags", "first_seen"]
    assert {row[1] for row in rows[1:]} == {IP, "https://evil.example.org/a", SHA}

    chosen = admin.post(
        "/api/iocs/export", json={"scope": scope, "fields": ["value", "lists", "per_source"], "defang": True}
    )
    rows = list(csv.reader(io.StringIO(chosen.text)))
    # One column for each source there is: the connectors that judge indicators.
    assert rows[0] == ["value", "lists", "greynoise", "shodan"]
    assert "hxxps://evil[.]example[.]org/a" in {row[0] for row in rows[1:]} and rows[1][1] == "Wave A"

    text = admin.post("/api/iocs/export", json={"scope": scope, "format": "txt"}).text
    assert sorted(text.split()) == sorted([IP, "https://evil.example.org/a", SHA])
    stix = admin.post("/api/iocs/export", json={"scope": scope, "format": "stix"}).json()
    assert sum(1 for o in stix["objects"] if o["type"] == "indicator") == 3
    misp = admin.post("/api/iocs/export", json={"scope": scope, "format": "misp"}).json()
    assert misp["Event"]["info"] == "Nik indicators: Wave A" and len(misp["Event"]["Attribute"]) == 3

    # Nik's own JSON comes back as it left: tags and lists included.
    own = admin.post(
        "/api/iocs/export", json={"scope": scope, "format": "json", "fields": ["type", "value", "tags", "lists"]}
    ).text
    assert json.loads(own)["format"] == "nik-iocs"
    admin.post("/api/iocs/remove", json={"list": listed["id"]})
    assert admin.delete(f"/api/iocs/lists/{listed['id']}").status_code == 204
    assert admin.get("/api/iocs").json()["total"] == 0
    back = admin.post("/api/iocs", json={"text": own, "origin": "import"}).json()
    assert back["added"] == 3
    rows = admin.get("/api/iocs").json()["iocs"]
    assert all(r["origin"] == "import" and r["tags"] == ["wave"] for r in rows)
    assert all([entry["name"] for entry in r["lists"]] == ["Wave A"] for r in rows)

    selection = admin.post(
        "/api/iocs/export", json={"scope": {"items": [{"type": "ip", "value": IP}]}, "format": "txt"}
    ).text
    assert selection == f"{IP}\n"


def test_export_says_the_isp_and_the_as_of_an_address(admin: TestClient):
    from app.core.models import Enrichment

    admin.post("/api/iocs", json={"text": f"{IP}\n8.8.8.8\n{SHA}"})
    with SessionLocal() as db:
        for value, provider, data in (
            (IP, "abuseipdb", {"isp": "Example Hosting Ltd", "score": 100}),
            (IP, "virustotal", {"asn": 64500, "owner": "EXAMPLE-NET"}),
            ("8.8.8.8", "otx", {"asn": "AS15169 GOOGLE", "country": "United States"}),
            ("8.8.8.8", "shodan", {"asn": "AS15169", "isp": "Google LLC", "org": "Google LLC"}),
        ):
            db.add(
                Enrichment(
                    type="ip",
                    value=value,
                    provider=provider,
                    status="done",
                    verdict="unknown",
                    data=data,
                    checked_at="2026-12-28T00:00:00+00:00",
                )
            )
        db.commit()
    items = [{"type": "ip", "value": IP}, {"type": "ip", "value": "8.8.8.8"}, {"type": "sha256", "value": SHA}]
    scope = {"items": items}

    out = admin.post("/api/iocs/export", json={"scope": scope, "fields": ["value", "isp_as"]})
    rows = list(csv.reader(io.StringIO(out.text)))
    assert rows[0] == ["value", "isp_as"]
    assert dict(rows[1:]) == {
        IP: "AS64500 EXAMPLE-NET; Example Hosting Ltd",
        "8.8.8.8": "AS15169 GOOGLE; Google LLC",
        SHA: "",
    }
    own = admin.post("/api/iocs/export", json={"scope": scope, "format": "json", "fields": ["value", "isp_as"]})
    assert {"value": IP, "isp_as": "AS64500 EXAMPLE-NET; Example Hosting Ltd"} in own.json()["iocs"]

    # One source with a number only, one with a name only, nothing at all.
    assert lib.isp_as_of({"greynoise": {"asn": "AS521", "organization": "Example Org"}}) == "AS521 Example Org"
    assert lib.isp_as_of({"a": {"asn": 521}, "b": {"isp": "Example ISP"}}) == "AS521; Example ISP"
    assert lib.isp_as_of({"a": {"org": "Example Org", "asn": None}}) == "Example Org"
    assert lib.isp_as_of({"a": {"asn": "", "isp": "None"}}) == ""


def test_a_list_is_a_feed_for_machines(admin: TestClient):
    listed = admin.post(
        "/api/iocs",
        json={"text": f"{IP}\nevil.example.org\nold.example.org", "list": {"name": "Blocklist"}},
    ).json()["list"]
    admin.patch("/api/iocs/item", json={"type": "domain", "value": "old.example.org", "expires": "2020-01-01"})
    key = make_key(admin, roles=["viewer"])
    url = f"/api/iocs/lists/{listed['id']}/feed"

    anonymous = TestClient(admin.app)
    assert anonymous.get(url).status_code == 401
    assert anonymous.get(url, headers=key).text.split() == ["evil.example.org", IP]  # the expired one is left out
    assert anonymous.get(f"{url}?types=ip", headers=key).text == f"{IP}\n"
    basic = base64.b64encode(f"nik:{key['X-API-Key']}".encode()).decode()
    assert anonymous.get(url, headers={"Authorization": f"Basic {basic}"}).status_code == 200
    wrong = base64.b64encode(b"nik:nope").decode()
    assert anonymous.get(url, headers={"Authorization": f"Basic {wrong}"}).status_code == 401

    admin.patch(f"/api/iocs/lists/{listed['id']}", json={"tlp": "red"})
    assert anonymous.get(url, headers=key).status_code == 403


def test_bulk_check_says_what_it_costs_then_works_in_the_background(admin: TestClient, fake_http):
    answers, calls = fake_http
    answers["https://internetdb.shodan.io/"] = (200, {"ports": [80], "tags": ["tor"]})
    answers["https://api.greynoise.io/"] = (200, {"classification": "malicious", "noise": True})
    listed = admin.post("/api/iocs", json={"text": f"{IP}\n185.220.101.48\n10.0.0.9", "list": {"name": "Feed"}}).json()[
        "list"
    ]
    scope = {"list": listed["id"]}

    dry = admin.post("/api/iocs/check", json={"scope": scope, "dryRun": True}).json()
    assert dry["check"] is None and calls == []
    assert dry["plan"]["total"] == 3 and dry["plan"]["toAsk"] == 2 and dry["plan"]["neverSent"] == 1
    assert {s["provider"]: s["needed"] for s in dry["plan"]["sources"]} == {"greynoise": 2, "shodan": 2}

    started = admin.post("/api/iocs/check", json={"scope": scope}).json()["check"]
    assert started["status"] == "running" and started["total"] == 2 and started["done"] == 0
    with SessionLocal() as db:
        assert service.run_checks(db, admin.get("/api/settings").json(), budget_seconds=5) == 4
    done = admin.get(f"/api/iocs/checks/{started['id']}").json()
    assert done["status"] == "done" and done["done"] == 2 and done["verdicts"] == {"malicious": 2}
    rows = {r["value"]: r for r in admin.get("/api/iocs").json()["iocs"]}
    assert rows[IP]["verdict"] == "malicious" and rows[IP]["checkedAt"]

    # Fresh answers are reused: nothing left to ask.
    again = admin.post("/api/iocs/check", json={"scope": scope, "dryRun": True}).json()["plan"]
    assert again["toAsk"] == 0 and again["reused"] == 2
    assert (
        admin.post("/api/iocs/check", json={"scope": scope, "force": True, "dryRun": True}).json()["plan"]["toAsk"] == 2
    )


def test_a_check_out_of_quota_says_so_and_goes_on_later(admin: TestClient, fake_http):
    answers, _ = fake_http
    answers["https://internetdb.shodan.io/"] = (200, {"ports": [], "tags": []})
    answers["https://api.greynoise.io/"] = (200, {"classification": "benign", "noise": False})
    # The instance of GreyNoise may ask twice a day, and has asked once: one request left.
    with SessionLocal() as db:
        greynoise = db.scalars(select(Connection).where(Connection.connector_id == "greynoise")).one()
        greynoise.key_policy = instance_keys.clean_policy({"perDay": 2})
        instance_keys.used(db, greynoise, instance_keys.MAIN, time.time())
        db.commit()
    admin.post("/api/iocs", json={"text": f"{IP}\n185.220.101.48"})
    check = admin.post("/api/iocs/check", json={"scope": {"filters": {}}}).json()
    source = next(s for s in check["plan"]["sources"] if s["provider"] == "greynoise")
    assert source["leftToday"] == 1 and source["today"] == 1 and source["later"] == 1

    with SessionLocal() as db:
        service.run_checks(db, admin.get("/api/settings").json(), budget_seconds=5)
    state = admin.get(f"/api/iocs/checks/{check['check']['id']}").json()
    assert state["status"] == "waiting" and state["done"] == 1
    assert state["message"].startswith("GreyNoise: every key is used up")

    with SessionLocal() as db:  # the next day
        instance_keys.forget(db, greynoise.id)
        db.commit()
    with SessionLocal() as db:
        service.run_checks(db, admin.get("/api/settings").json(), budget_seconds=5)
    assert admin.get(f"/api/iocs/checks/{check['check']['id']}").json()["status"] == "done"

    stopped = admin.post("/api/iocs/check", json={"scope": {"filters": {}}, "force": True}).json()["check"]
    assert admin.post(f"/api/iocs/checks/{stopped['id']}/stop").json()["status"] == "stopped"


def test_a_watched_list_raises_an_alert_when_an_incident_holds_one_of_its_indicators(admin: TestClient):
    watched = admin.post("/api/iocs", json={"text": IP, "list": {"name": "AsyncRAT C2", "watch": True}}).json()["list"]
    assert watched["watch"] is True
    admin.post("/api/iocs", json={"text": "198.51.100.7", "list": {"name": "Quiet"}})
    assert admin.get("/api/iocs/alerts").json()["alerts"] == []

    _incident(admin, "inc1", f"curl http://{IP}/gate.php; curl http://198.51.100.7/")
    alerts = admin.get("/api/iocs/alerts").json()["alerts"]
    assert len(alerts) == 1
    assert alerts[0]["value"] == IP and alerts[0]["list"]["name"] == "AsyncRAT C2"
    assert alerts[0]["incident"] == {"id": "inc1", "name": "inc1"} and alerts[0]["seen"] is False
    assert admin.get("/api/iocs").json()["alerts"] == 1
    audit = admin.get("/api/audit").json()
    assert any(entry["action"] == "ioc.watch_hit" for entry in audit["entries"])

    # Saving the incident again does not repeat the alert.
    doc = admin.get("/api/incidents/inc1").json()
    assert admin.patch("/api/incidents/inc1", json={"data": doc["data"]}).status_code == 200
    assert len(admin.get("/api/iocs/alerts").json()["alerts"]) == 1
    assert admin.post("/api/iocs/alerts/seen").json() == {"seen": 1}
    assert admin.get("/api/iocs").json()["alerts"] == 0


def test_an_incidents_indicators_become_a_list(admin: TestClient):
    _incident(admin, "inc1", f"curl http://{IP}/gate.php")
    made = admin.post("/api/iocs/lists", json={"name": "From inc1", "scope": {"incident": "inc1"}})
    assert made.status_code == 201 and made.json()["count"] == 2  # the URL and its address
    detail = admin.get(f"/api/iocs/lists/{made.json()['id']}").json()
    assert detail["counts"]["all"] == 2 and detail["counts"]["inIncidents"] == 2


def test_only_the_author_or_an_admin_removes_a_list_and_read_keys_cannot_write(admin: TestClient):
    listed = admin.post("/api/iocs", json={"text": IP, "list": {"name": "Mine"}}).json()["list"]
    reader = make_key(admin, roles=["viewer"])
    writer = make_key(admin, label="writer", roles=["analyst"])
    other = TestClient(admin.app)
    assert other.get("/api/iocs", headers=reader).status_code == 200
    assert other.post("/api/iocs", headers=reader, json={"text": IP}).status_code == 403
    assert other.delete(f"/api/iocs/lists/{listed['id']}", headers=writer).status_code == 403
    assert admin.delete(f"/api/iocs/lists/{listed['id']}").status_code == 204


# --------------------------------------------------------------------------- #
# The history of a list, and tags on a selection                              #
# --------------------------------------------------------------------------- #
def test_a_check_of_a_list_writes_its_history_and_what_changed(admin: TestClient, fake_http):
    answers, _calls = fake_http
    answers["https://internetdb.shodan.io/"] = (200, {"ports": [80], "tags": []})
    answers["https://api.greynoise.io/"] = (200, {"classification": "benign", "noise": False})
    listed = admin.post("/api/iocs", json={"text": f"{IP}\n185.220.101.48", "list": {"name": "Watched"}}).json()["list"]
    history = f"/api/iocs/lists/{listed['id']}/history"
    assert admin.get(history).json() == {"last": None, "history": [], "changes": []}
    settings = admin.get("/api/settings").json()

    def check(force: bool = False) -> str:
        started = admin.post("/api/iocs/check", json={"scope": {"list": listed["id"]}, "force": force}).json()["check"]
        with SessionLocal() as db:
            service.run_checks(db, settings, budget_seconds=5)
        return started["id"]

    # The first check: nobody knew, now both are harmless. That is a change worth a line each.
    first = check()
    found = admin.get(history).json()
    assert found["last"]["total"] == 2 and found["last"]["changed"] == 2 and found["history"][0]["checkId"] == first
    assert found["history"][0]["byVerdict"] == {"harmless": 2}
    assert {(c["value"], c["old"], c["new"]) for c in found["changes"]} == {
        (IP, "", "harmless"),
        ("185.220.101.48", "", "harmless"),
    }
    assert found["last"]["text"] == "2 changed otherwise"
    # The sources change their mind about everything: the next check says how many became malicious.
    answers["https://api.greynoise.io/"] = (200, {"classification": "malicious", "noise": True})
    second = check(force=True)
    found = admin.get(history).json()
    assert [line["checkId"] for line in found["history"]] == [second, first]
    assert found["last"]["becameMalicious"] == 2 and found["last"]["text"] == "2 became malicious"
    assert all(change["old"] == "harmless" and change["new"] == "malicious" for change in found["changes"])
    # Then one clears.
    answers["https://api.greynoise.io/"] = (200, {"classification": "benign", "noise": False})
    check(force=True)
    found = admin.get(history).json()
    assert found["last"]["cleared"] == 2 and found["last"]["text"] == "2 cleared" and len(found["history"]) == 3
    # Nothing changed: a line of history, no rows.
    check(force=True)
    found = admin.get(history).json()
    assert found["last"]["changed"] == 0 and found["last"]["text"] == "nothing changed" and found["changes"] == []
    # A check of a selection, or of a filter, is not a check of the list.
    admin.post("/api/iocs/check", json={"scope": {"items": [{"type": "ip", "value": IP}]}, "force": True})
    with SessionLocal() as db:
        service.run_checks(db, settings, budget_seconds=5)
    assert len(admin.get(history).json()["history"]) == 4
    # The history goes with its list.
    assert admin.delete(f"/api/iocs/lists/{listed['id']}").status_code == 204
    assert admin.get(history).status_code == 404
    with SessionLocal() as db:
        from app.core.models import IocListHistory, IocVerdictChange

        assert db.scalars(select(IocListHistory)).all() == [] and db.scalars(select(IocVerdictChange)).all() == []


def test_a_list_whose_sources_had_all_answered_gets_its_line_at_once(admin: TestClient, fake_http):
    answers, _calls = fake_http
    answers["https://internetdb.shodan.io/"] = (200, {"ports": [], "tags": []})
    answers["https://api.greynoise.io/"] = (200, {"classification": "benign", "noise": False})
    listed = admin.post("/api/iocs", json={"text": IP, "list": {"name": "Known"}}).json()["list"]
    scope = {"scope": {"list": listed["id"]}}
    admin.post("/api/iocs/check", json=scope)
    with SessionLocal() as db:
        service.run_checks(db, admin.get("/api/settings").json(), budget_seconds=5)
    # Fresh answers are reused: the check is over as it starts, and the list still gets its line.
    again = admin.post("/api/iocs/check", json=scope).json()["check"]
    assert again["status"] == "done"
    found = admin.get(f"/api/iocs/lists/{listed['id']}/history").json()
    assert len(found["history"]) == 2 and found["last"]["changed"] == 0


def test_tags_are_added_to_and_taken_off_a_selection_at_once(admin: TestClient):
    _incident(admin, "tagged", "curl http://seen-in-incident.example/a")
    admin.post("/api/iocs", json={"items": [{"value": IP, "tags": ["old", "keep"]}, {"value": "evil.example"}]})

    def tags() -> dict[str, list[str]]:
        return {row["value"]: row["tags"] for row in admin.get("/api/iocs").json()["iocs"]}

    picked = [{"type": "ip", "value": IP}, {"type": "domain", "value": "evil.example"},
              {"type": "domain", "value": "seen-in-incident.example"}]  # fmt: skip
    done = admin.post("/api/iocs/tags", json={"items": picked, "add": ["Campaign-Q4", "keep"], "remove": ["OLD"]})
    assert done.status_code == 200 and done.json() == {"changed": 3, "unchanged": 0}
    found = tags()
    assert found[IP] == ["keep", "campaign-q4"] and found["evil.example"] == ["campaign-q4", "keep"]
    # One seen only in an incident got a record to hold its tags.
    assert found["seen-in-incident.example"] == ["campaign-q4", "keep"]
    # Again: nothing to change, and it says so.
    assert admin.post("/api/iocs/tags", json={"items": picked, "add": ["keep"]}).json() == {
        "changed": 0,
        "unchanged": 3,
    }
    # By a filter: every indicator with a tag loses it.
    off = admin.post("/api/iocs/tags", json={"filters": {"q": "tag:campaign-q4"}, "remove": ["campaign-q4"]})
    assert off.json()["changed"] == 3 and "campaign-q4" not in sum(tags().values(), [])
    assert admin.post("/api/iocs/tags", json={"items": picked}).status_code == 422
    # One line of the audit log for each request, not one for each indicator.
    entries = admin.get("/api/audit", params={"q": "action:ioc.tag"}).json()["entries"]
    assert (
        len(entries) == 3 and "Tags on 3 indicator(s): added campaign-q4, keep; removed old" in entries[-1]["details"]
    )
    viewer = make_key(admin, label="v", roles=["viewer"])
    assert admin.post("/api/iocs/tags", json={"items": picked, "add": ["x"]}, headers=viewer).status_code == 403
