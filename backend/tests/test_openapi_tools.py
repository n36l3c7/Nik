"""The API as tools (7.4): what ``/api/openapi.json`` says of every operation (``core/tools.py``).

``tests/data/openapi_tools.json`` is the inventory: every operation by its name, with its method,
its path and its ``x-nik-tool``. A route added, renamed or described otherwise changes it, and
the test below then fails with what changed: look at the difference, and when it is what you
meant write the file again with

    python -m tests.test_openapi_tools

A name that is in the file is held by clients (MAGI names its tools after it): do not change one.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from fastapi.testclient import TestClient

from app.core import tools
from app.main import app as fastapi_app

INVENTORY = Path(__file__).parent / "data" / "openapi_tools.json"

# What an analyst may call and is still never a tool, because of a word of its path. A route that
# an integration should reach must not be added here: give it another path.
ANALYST_NEVER_TOOLS = {
    # The password of an evidence collection: a secret.
    ("POST", "/api/incidents/{incident_id}/evidence/collections/{source_id}/password"),
    ("GET", "/api/iocs/found/settings"),
    ("GET", "/api/automation/instances"),
    ("PUT", "/api/settings"),
    # Whether an account exists: for the system that integrates with Nik, not a tool of a model.
    ("GET", "/api/users/lookup"),
}


def _document() -> dict:
    fastapi_app.openapi_schema = None
    return fastapi_app.openapi()


def _operations(document: dict):
    for path, item in document["paths"].items():
        for method in tools.METHODS:
            if method in item:
                yield method.upper(), path, item[method]


def inventory() -> dict:
    return {
        op["operationId"]: {"method": method, "path": path, "tool": op["x-nik-tool"]}
        for method, path, op in sorted(_operations(_document()), key=lambda found: found[2]["operationId"])
    }


def test_every_operation_has_a_name_of_its_own_that_a_tool_can_carry():
    names = [op["operationId"] for _, _, op in _operations(_document())]
    assert len(names) == len(set(names)), sorted({n for n in names if names.count(n) > 1})
    for name in names:
        # MAGI calls the tool nik__<name>, 64 characters at most.
        assert re.fullmatch(r"[a-z][a-z0-9_]{1,56}", name), name


def test_the_inventory_is_what_the_document_says():
    kept = json.loads(INVENTORY.read_text())
    now = inventory()
    gone, new = sorted(set(kept) - set(now)), sorted(set(now) - set(kept))
    changed = {name: (kept[name], now[name]) for name in set(kept) & set(now) if kept[name] != now[name]}
    assert not (gone or new or changed), (
        f"the operations changed: see the top of this file.\ngone: {gone}\nnew: {new}\nchanged: {changed}"
    )


def test_every_operation_says_what_kind_of_tool_it_is():
    for method, path, op in _operations(_document()):
        tool = op["x-nik-tool"]
        if tool.get("exclude"):
            assert tool == {"exclude": True}, (method, path)
            continue
        assert set(tool) == {"kind", "permission", "changes_outside", "destructive", "safe_default"}, (method, path)
        assert tool["kind"] in ("read", "write") and tool["permission"], (method, path)
        if method == "GET":
            assert tool["kind"] == "read", path
        if method == "DELETE":
            assert tool["kind"] == "write" and tool["destructive"], path
        # Nothing that writes, reaches outside or cannot be undone is suggested as safe.
        if tool["kind"] == "write" or tool["changes_outside"] or tool["destructive"]:
            assert tool["safe_default"] is False, (method, path)
        assert op.get("summary"), (method, path)


def test_what_must_never_be_a_tool_is_excluded():
    tools_of = {(method, path): op["x-nik-tool"] for method, path, op in _operations(_document())}
    for method, path in (
        ("POST", "/api/auth/login"),
        ("GET", "/api/auth/me"),
        ("POST", "/api/keys"),
        ("GET", "/api/users"),
        ("GET", "/api/users/names"),
        ("POST", "/api/backups/run"),
        ("GET", "/api/recovery"),
        ("GET", "/api/settings"),
        ("POST", "/api/webhooks"),
        ("POST", "/api/automation/hooks/{token}"),
        ("GET", "/api/automation/instances"),
        ("POST", "/api/automation/credentials"),
        ("POST", "/api/backup/import"),
    ):
        assert tools_of[(method, path)] == {"exclude": True}, (method, path)
    # A person's session only: a key could not call it.
    for method, path, route in tools.routes(fastapi_app):
        if (method, path) in tools_of and tools.gate(route) in ("session", "admin-session", "public"):
            assert tools_of[(method, path)] == {"exclude": True}, (method, path)


def test_no_operation_of_an_analyst_is_lost_to_a_word_of_its_path():
    lost = set()
    for method, path, route in tools.routes(fastapi_app):
        who = tools.gate(route)
        if isinstance(who, tuple) and set(who) & {"read", "write", "automation.run"} and tools.excluded(path, who):
            lost.add((method, path))
    assert lost == ANALYST_NEVER_TOOLS, (
        f"an operation analysts use is under a path that is never a tool: {sorted(lost ^ ANALYST_NEVER_TOOLS)}"
    )


def test_what_reaches_other_systems_says_so():
    tools_of = {(method, path): op["x-nik-tool"] for method, path, op in _operations(_document())}
    for method, path in (
        ("POST", "/api/automation/playbooks/{playbook_id}/run"),
        ("POST", "/api/incidents/{incident_id}/war-room/command"),
        ("POST", "/api/playground/command"),
        ("POST", "/api/iocs/check"),
        ("POST", "/api/enrichment/check"),
        ("POST", "/api/artifacts/urls"),
        ("POST", "/api/incidents/{incident_id}/mirror/sync"),
        ("POST", "/api/automation/approvals/{approval_id}"),
    ):
        tool = tools_of[(method, path)]
        assert tool["changes_outside"] and tool["kind"] == "write" and not tool["safe_default"], (method, path)
    assert tools_of[("POST", "/api/incidents/bulk")]["destructive"]
    assert tools_of[("POST", "/api/incidents/{incident_id}/archive")]["destructive"]
    assert tools_of[("POST", "/api/query")] == {
        "kind": "read",
        "permission": ["signed-in"],
        "changes_outside": False,
        "destructive": False,
        "safe_default": True,
    }
    # A sample is malware: reading it out is never suggested as safe.
    assert tools_of[("GET", "/api/samples/{sha256}/download")]["safe_default"] is False


def test_the_document_describes_the_error_body_and_the_idempotency_key():
    document = _document()
    assert set(document["components"]["schemas"]["Error"]["required"]) == {"code", "message"}
    text = json.dumps(document)
    assert "HTTPValidationError" not in text
    refs = set(re.findall(r'"#/components/schemas/([^"]+)"', text))
    assert refs <= set(document["components"]["schemas"]), refs - set(document["components"]["schemas"])
    for method, path, op in _operations(document):
        assert op["responses"]["default"] == {"$ref": "#/components/responses/Error"}, (method, path)
        named = [p["name"] for p in op.get("parameters", []) if "name" in p]
        assert (named.count("Idempotency-Key") == 1) == (method == "POST"), (method, path)


def test_the_document_is_served_as_it_is_built(client: TestClient):
    served = client.get("/api/openapi.json").json()
    assert served["paths"]["/api/incidents"]["post"]["operationId"] == "create_incident"
    assert served["paths"]["/api/incidents"]["post"]["x-nik-tool"]["kind"] == "write"


if __name__ == "__main__":
    INVENTORY.write_text(json.dumps(inventory(), indent=1, sort_keys=True) + "\n")
    print(f"wrote {INVENTORY}")
