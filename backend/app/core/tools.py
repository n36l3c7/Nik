"""The API as tools: what ``/api/openapi.json`` says of each operation beyond its shapes.

A system that drives Nik on behalf of a language model (MAGI is the first) builds one tool from
each operation of the OpenAPI document. For that the document has to say, of every operation:

- a stable name (``operationId``): the name of the function that serves it, and for the few
  functions that share a name the one written in ``OPERATION_IDS``;
- ``x-nik-tool``: whether it reads or writes, the permission it asks for, whether it reaches
  other systems, whether it cannot be undone, and what Nik suggests about running it without a
  person's approval. A route that must never be a tool says ``{"exclude": true}`` and nothing else;
- the body of an error, the same for every answer that is not a 2xx (``core/errors.py``);
- the headers every operation honours: ``Idempotency-Key`` on a POST, and the ``X-MAGI-*``
  headers that say on whose behalf a call is made (``core/origin.py``).

Everything here is derived from the routes (method, path, the gate they declare) and from the
short tables below, so a new route is described without anybody remembering to: the test
``tests/test_openapi_tools.py`` fails when one is not, and holds the inventory of the names.

What is written here is information for the caller, never permission: a key can do what its
roles grant, whatever the document says.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any

from . import security

METHODS = ("get", "post", "put", "patch", "delete")

# The functions that serve more than one route: each route gets a name of its own, written here
# once and never changed (a client holds on to it).
OPERATION_IDS: dict[tuple[str, str], str] = {
    ("DELETE", "/api/auth/sessions/{session_id}"): "end_own_session",
    ("DELETE", "/api/users/{user_id}/sessions/{session_id}"): "end_user_session",
    ("GET", "/api/bulk/settings"): "get_bulk_settings",
    ("PUT", "/api/bulk/settings"): "put_bulk_settings",
    ("GET", "/api/settings/archive"): "get_archive_settings",
    ("PUT", "/api/settings/archive"): "put_archive_settings",
    ("GET", "/api/iocs/found/settings"): "get_found_indicator_settings",
    ("PUT", "/api/iocs/found/settings"): "put_found_indicator_settings",
    ("GET", "/api/automation/settings"): "get_automation_settings",
    ("PUT", "/api/automation/settings"): "put_automation_settings",
    ("GET", "/api/bulk/{job_id}"): "get_bulk_job",
    ("POST", "/api/bulk/{job_id}/retry"): "retry_bulk_job",
    ("POST", "/api/mirror/queue/{job_id}/retry"): "retry_mirror_job",
    ("POST", "/api/incidents/{incident_id}/war-room"): "add_war_room_note",
    ("GET", "/api/incidents/{incident_id}/evidence/sources"): "list_evidence_sources",
    ("GET", "/api/enrichment/sources"): "list_enrichment_sources",
    ("GET", "/api/incidents/{incident_id}/evidence/summary"): "get_evidence_summary",
    ("GET", "/api/sigma/rules/summary"): "get_sigma_rules_summary",
    ("POST", "/api/iocs/lists"): "create_indicator_list",
    ("GET", "/api/iocs/lists/{list_id}"): "get_indicator_list",
    ("DELETE", "/api/iocs/lists/{list_id}"): "delete_indicator_list",
    ("POST", "/api/query/check"): "check_query",
    ("POST", "/api/enrichment/check"): "check_enrichment",
    ("GET", "/api/incidents/{incident_id}/war-room"): "list_war_room_entries",
    ("GET", "/api/playground"): "list_playground_entries",
    ("GET", "/api/incidents/{incident_id}/war-room/{entry_id}"): "get_war_room_entry",
    ("GET", "/api/playground/{entry_id}"): "get_playground_entry",
    ("POST", "/api/incidents/{incident_id}/war-room/command"): "run_war_room_line",
    ("POST", "/api/playground/command"): "run_playground_line",
    ("PUT", "/api/backups/settings"): "write_backup_settings",
    ("PUT", "/api/recovery/settings"): "write_recovery_settings",
    ("GET", "/api/script-signatures"): "list_script_signatures",
    ("GET", "/api/flirt-signatures"): "list_flirt_signatures",
    ("PUT", "/api/script-signatures/{signature_id}"): "update_script_signature",
    ("PUT", "/api/flirt-signatures/{signature_id}"): "update_flirt_signature",
    ("DELETE", "/api/script-signatures/{signature_id}"): "delete_script_signature",
    ("DELETE", "/api/flirt-signatures/{signature_id}"): "delete_flirt_signature",
}
# The four sets of rules are served by functions of the same names.
for _prefix, _word in (
    ("/api/preprocess-rules", "preprocess"),
    ("/api/yara-rules", "yara"),
    ("/api/capa-rules", "capa"),
    ("/api/sigma/rules", "sigma"),
):
    OPERATION_IDS[("GET", _prefix)] = f"list_{_word}_rules"
    OPERATION_IDS[("POST", _prefix)] = f"create_{_word}_rule"
    OPERATION_IDS[("PUT", _prefix + "/{rule_id}")] = f"update_{_word}_rule"
    OPERATION_IDS[("DELETE", _prefix + "/{rule_id}")] = f"delete_{_word}_rule"
    if _word != "preprocess":
        OPERATION_IDS[("POST", _prefix + "/validate")] = f"validate_{_word}_rule"

# Never tools: a word of the path is one of these (the list MAGI refuses by is the same), or the
# route is under one of the branches, or only a person's session may call it.
_EXCLUDED = re.compile(
    r"(?:auth|authentication|login|logout|signin|signout|sso|saml|oidc|oauth2?|mfa|2fa|totp"
    r"|passwords?|passwd|(?:api)?keys?|tokens?|users?|roles?|permissions?|admins?"
    r"|policy|policies|backups?|recovery|settings?|configs?|configuration|secrets?|credentials?"
    r"|webhooks?|hooks?|metrics)"
)
_EXCLUDED_BRANCHES = ("/api/automation/instances", "/api/internal", "/api/backup", "/api/storage", "/api/health")
# Gates that a key cannot pass, or that are no gate at all.
_NO_KEY = ("public", "session", "admin-session")

# POST routes that change nothing: they compute, check or search.
_READ_LAST = frozenset({"plan", "validate", "try", "inspect", "dependencies", "status"})
_READ_POSTS = frozenset(
    {
        "/api/query",
        "/api/query/aggregate",
        "/api/query/check",
        "/api/iocs/parse",
        "/api/audit/chain/verify",
        "/api/automation/connectors/check",
        # Runs a read command of a connector, or a look-up: it reaches another system and
        # changes nothing there (commands.read_commands is what it accepts).
        "/api/playground/query",
    }
)

# What reaches another system: a connector command, a look-up at a source of threat intelligence,
# a visit to an address, a mirror, a fetch. A playbook or a command line may do any of these.
_OUTSIDE = tuple(
    re.compile(pattern)
    for pattern in (
        r"/api/automation/playbooks/\{[^}]+\}/(?:run|debug|hook)",
        r"/api/automation/runs/\{[^}]+\}/(?:debug|steps/\{[^}]+\}/resolve)",
        r"/api/automation/approvals/\{[^}]+\}",
        r"/api/automation/scripts/\{[^}]+\}/test",
        r"/api/incidents/\{[^}]+\}/war-room/command",
        r"/api/incidents/\{[^}]+\}/script-buttons/run",
        r"/api/incidents/\{[^}]+\}/mirror(?:/sync)?",
        r"/api/playground/command",
        r"/api/enrichment/check",
        r"/api/iocs/(?:check|analyse)",
        r"/api/fetch/\{[^}]+\}/(?:run|mirror/apply)",
        r"/api/mirror/queue/\{[^}]+\}/retry",
        r"/api/artifacts/urls",
        r"/api/urls/\{[^}]+\}/rescan",
        r"/api/browser/sessions(?:/.*)?",
        r"/api/audit/forwarding/test",
        r"/api/packs/catalogue/refresh",
        r"/api/packs/catalogue/\{[^}]+\}/inspect",
    )
)

# What cannot be undone, or stands for many changes at once.
_DESTRUCTIVE = re.compile(r"(?:archive|purge|delete|remove|erase|wipe|destroy|clear|merge|bulk|reset|restore|import)")
# Reads that hand out a file as it is (a sample is malware): never suggested as safe.
_FILES = re.compile(r"(?:download|export|raw|original|content)")

# What the roles an integration is given hold (``viewer``, ``analyst``): reading with one of them
# is what Nik suggests may be done without asking a person.
_ANALYST = frozenset({"read", "write", "automation.run", "signed-in"})

ERROR_SCHEMA = "Error"
ERROR = {
    "type": "object",
    "title": "Error",
    "description": "The body of every answer that is not a 2xx.",
    "required": ["code", "message"],
    "properties": {
        "code": {
            "type": "string",
            "description": "What went wrong, as a word a program compares: `not_found`, `forbidden`, "
            "`validation_error`, `precondition_failed`, or one of a route's own.",
        },
        "message": {"type": "string", "description": "The same, as a sentence for a person."},
        "details": {
            "description": "What a program may need to act on it: for `validation_error` the list of the "
            "values refused (`loc`, `msg`, `type`). Null when there is nothing more to say.",
        },
        "detail": {
            "description": "What `message` or `details` holds, as Nik gave it before 7.5: kept for older clients."
        },
    },
}

IDEMPOTENCY_KEY = {
    "name": "Idempotency-Key",
    "in": "header",
    "required": False,
    "schema": {"type": "string", "minLength": 1, "maxLength": 200},
    "description": "A key of the caller's choosing for this request. A request sent again with the same "
    "key, by the same caller, to the same address and with the same body gets the first answer "
    "back and changes nothing twice; with another body it is refused (422 `idempotency_key_reused`).",
}


def routes(app: Any, found: Any = None, prefix: str = "") -> Iterator[tuple[str, str, Any]]:
    """Every (method, path, route) of the application, through the routers it includes."""
    for route in app.routes if found is None else found:
        inner = getattr(route, "original_router", None)
        if inner is not None:
            yield from routes(app, inner.routes, prefix + (getattr(route.include_context, "prefix", "") or ""))
            continue
        for method in sorted(getattr(route, "methods", None) or ()):
            if method not in ("HEAD", "OPTIONS"):
                yield method, prefix + route.path, route


def gate(route: Any) -> tuple[str, ...] | str:
    """Who may call a route, as its dependencies declare it: the permissions (one is enough),
    ``signed-in``, ``session`` (a person, never a key), ``admin-session`` or ``public``."""
    found: list[tuple[str, ...] | str] = []

    def walk(node: Any) -> None:
        if node.call is security.admin_session:
            found.append("admin-session")
            return
        if hasattr(node.call, "permissions"):
            found.append(tuple(node.call.permissions) or "signed-in")
        elif node.call is security.principal:
            found.append("signed-in")
        elif node.call is security.current_user:
            found.append("session")
        for sub in node.dependencies:
            walk(sub)

    dependant = getattr(route, "dependant", None)
    if dependant is not None:
        walk(dependant)
    for one in found:  # a permission wins over the plain sign-in it is built on
        if isinstance(one, tuple) or one == "admin-session":
            return one
    return found[0] if found else "public"


def _words(path: str) -> set[str]:
    """The words of the literal segments of a path, lower case (``apiKeys`` is two)."""
    words: set[str] = set()
    for segment in path.split("/")[2:]:
        if not segment.startswith("{"):
            words.update(w.lower() for w in re.findall(r"[A-Z]?[a-z0-9]+|[A-Z0-9]+(?![a-z])", segment))
            words.update(re.findall(r"[a-z0-9]+", segment.lower()))
    return words


def excluded(path: str, who: tuple[str, ...] | str) -> bool:
    if isinstance(who, str) and who in _NO_KEY:
        return True
    if any(path == branch or path.startswith(branch + "/") for branch in _EXCLUDED_BRANCHES):
        return True
    return any(_EXCLUDED.fullmatch(word) for word in _words(path))


def describe(method: str, path: str, who: tuple[str, ...] | str) -> dict[str, Any]:
    """The ``x-nik-tool`` of one operation."""
    if excluded(path, who):
        return {"exclude": True}
    method = method.upper()
    last = path.rstrip("/").rsplit("/", 1)[-1]
    words = _words(path)
    outside = any(pattern.fullmatch(path) for pattern in _OUTSIDE) and method != "GET"
    reads = method == "GET" or (method == "POST" and (last in _READ_LAST or path in _READ_POSTS))
    destructive = method == "DELETE" or (not reads and any(_DESTRUCTIVE.fullmatch(word) for word in words))
    if outside:
        reads = False
    permission = list(who) if isinstance(who, tuple) else [who]
    safe = reads and not any(_FILES.fullmatch(word) for word in words) and bool(_ANALYST & set(permission))
    return {
        "kind": "read" if reads else "write",
        # One of them is enough. ``signed-in``: any key.
        "permission": permission,
        "changes_outside": outside,
        "destructive": destructive,
        "safe_default": safe,
    }


def complete(app: Any, document: dict[str, Any]) -> dict[str, Any]:
    """Add to the OpenAPI document of ``app`` what makes each operation a tool."""
    served = {(method, path): route for method, path, route in routes(app)}
    components = document.setdefault("components", {})
    components.setdefault("schemas", {})[ERROR_SCHEMA] = ERROR
    error = {"application/json": {"schema": {"$ref": f"#/components/schemas/{ERROR_SCHEMA}"}}}
    components.setdefault("responses", {})[ERROR_SCHEMA] = {
        "description": "Refused, not found, or failed: `code` says which.",
        "content": error,
    }
    for path, item in document.get("paths", {}).items():
        for method in METHODS:
            operation = item.get(method)
            if operation is None:
                continue
            route = served.get((method.upper(), path))
            if route is None:  # a route FastAPI adds itself
                operation["x-nik-tool"] = {"exclude": True}
                continue
            operation["operationId"] = OPERATION_IDS.get((method.upper(), path), route.name)
            operation["x-nik-tool"] = describe(method, path, gate(route))
            responses = operation.setdefault("responses", {})
            # FastAPI's own shape for a refused value is replaced by the one Nik answers with.
            responses.pop("422", None)
            responses["default"] = {"$ref": f"#/components/responses/{ERROR_SCHEMA}"}
            if method == "post":
                named = {p.get("name") for p in operation.get("parameters", []) if isinstance(p, dict)}
                if "Idempotency-Key" not in named:
                    operation.setdefault("parameters", []).append(dict(IDEMPOTENCY_KEY))
    # FastAPI's schemas of a refused value are not what Nik answers with.
    for name in ("HTTPValidationError", "ValidationError"):
        components["schemas"].pop(name, None)
    return document
