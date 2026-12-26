"""Automations, dashboards, playground and the sections of Settings."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any

from ...automation import graph as playbook_graph
from .. import Doc, Param, ViewError, cell, view
from .common import address, number, when

# The screens of the web app these views show (see ``screens.py``).
_PLAYBOOKS = ("playbooks", "playbook")
_ANALYSIS = ("business-hours", "mail-settings", "report-header")
_INDICATORS = ("allowlist", "enrichment-sources", "found-settings")
_RULES = ("sigma-rules", "sigma-rule", "yara-rules", "capa-rules", "flirt-signatures", "script-signatures")
_INCIDENTS = ("incident-types", "fields", "sla", "preprocess-rules", "archive-settings")
_AUTOMATION = ("packs", "connectors", "connector-instances", "automation-network", "automation-switch")
_SYSTEM = ("health", "workers", "bulk-jobs", "audit")

SCREENS: dict[str, tuple[str, ...] | str] = {
    "rail:automation": _PLAYBOOKS,
    "automation:playbooks": _PLAYBOOKS,
    "automation:runs": ("playbook-runs", "playbook-run"),
    "automation:approvals": ("approvals",),
    "automation:scripts": ("scripts", "script"),
    "rail:playground": ("playground",),
    "rail:dashboards": ("dashboards", "dashboard"),
    "settings:analysis": _ANALYSIS,
    "settings:hours": ("business-hours",),
    "settings:mail": ("mail-settings",),
    "settings:report": ("report-header",),
    "settings:indicators": _INDICATORS,
    "settings:allowlist": ("allowlist",),
    "settings:intel": ("enrichment-sources",),
    "settings:found": ("found-settings",),
    "settings:rules": _RULES,
    "settings:sigma": ("sigma-rules", "sigma-rule"),
    "settings:yara": ("yara-rules",),
    "settings:capa": ("capa-rules",),
    "settings:flirt": ("flirt-signatures",),
    "settings:scriptSignatures": ("script-signatures",),
    "settings:incidents": _INCIDENTS,
    "settings:incidentTypes": ("incident-types",),
    "settings:fields": ("fields",),
    "settings:sla": ("sla",),
    "settings:preprocess": ("preprocess-rules",),
    "settings:archiving": ("archive-settings",),
    "settings:lists": ("lists", "list"),
    "settings:automation": _AUTOMATION,
    "settings:contentPacks": ("packs",),
    "settings:connectors": ("connectors", "connector-instances"),
    "settings:credentials": "none: stored credentials are kept from a model (product rule: credentials)",
    "settings:automationNetwork": ("automation-network",),
    "settings:automationSwitch": ("automation-switch",),
    "settings:access": "none: every section of it is sign-in, accounts and roles or API keys (product rule)",
    "settings:account": "none: a person's own password, second factor and sessions (product rule: sign-in)",
    "settings:accounts": "none: accounts and roles are kept from a model (product rule)",
    "settings:signin": "none: the sign-in policy is kept from a model (product rule)",
    "settings:apikeys": "none: API keys are kept from a model (product rule)",
    "settings:system": _SYSTEM,
    "settings:health": ("health",),
    "settings:storage": "none: the storage of the server is kept from a model (product rule: storage)",
    "settings:keys": "none: the server keys are kept from a model (product rule: server keys)",
    "settings:workers": ("workers",),
    "settings:bulk": ("bulk-jobs",),
    "settings:backup": "none: backups and recovery are kept from a model (product rule)",
    "settings:audit": ("audit",),
}

# --- what every view here shares -------------------------------------------------------

_SECRET_NAME = re.compile(
    r"(?i)(pass(word|wd|phrase)?$|secret|token$|api[-_ ]?key|authorization|cookie|credential|private[-_]?key)"
)
_URL_USER = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)[^/\s@\"']+@")
_AUTH_WORD = re.compile(r"(?i)\b(bearer|basic)\s+(?!\{)[A-Za-z0-9._~+/=-]{8,}")
_QUERY_SECRET = re.compile(r"(?i)([?&](?:token|key|apikey|api_key|secret|sig|signature|password)=)(?!\{)[^&\s\"'#]+")
_HIDDEN = "[hidden]"


def _scrub(value: Any) -> Any:
    """``value`` with what looks like a password, a token or a key left out: a view shows no secret."""
    if isinstance(value, dict):
        named = isinstance(value.get("name"), str) and _SECRET_NAME.search(value["name"])
        out = {}
        for key, inner in value.items():
            secret = _SECRET_NAME.search(str(key)) or (named and key == "value")
            # A template ({{ … }}) says where a value comes from, not what it is.
            if secret and isinstance(inner, (str, dict, list)) and inner and "{{" not in str(inner):
                out[key] = _HIDDEN
            else:
                out[key] = _scrub(inner)
        return out
    if isinstance(value, list):
        return [_scrub(item) for item in value]
    if isinstance(value, str):
        text = _URL_USER.sub(rf"\1{_HIDDEN}@", value)
        text = _AUTH_WORD.sub(rf"\1 {_HIDDEN}", text)
        return _QUERY_SECRET.sub(rf"\1{_HIDDEN}", text)
    return value


def _payload(doc: Doc, label: str, value: Any, source: str, limit: int = 1_500) -> None:
    """What a step got, gave or sent: from outside, without secrets, cut."""
    if value in (None, "", {}, []):
        return
    doc.line(f"{label}:").untrusted(_scrub(value), source, limit=limit)


def _bounds(params: dict[str, Any], default: int = 50, most: int = 200) -> tuple[int, int]:
    limit = params.get("limit")
    return max(1, min(most, default if limit is None else limit)), max(0, params.get("offset") or 0)


async def _all_incidents_tlp(ask, doc: Doc) -> None:
    """For what may hold anything of any incident: the strictest TLP of all of them."""
    try:
        found = await ask.post("/api/query/aggregate", {"entity": "incidents", "groupBy": ["tlp"], "limit": 50})
    except ViewError:
        doc.tlp("red")
        return
    for row in found.get("rows") or []:
        doc.tlp(row[0] or "amber")
    if found.get("truncated"):
        doc.tlp("red")


async def _incidents_of(ask, doc: Doc, ids: list[Any]) -> dict[str, dict[str, Any]]:
    """The incidents rows belong to, and the TLP they give the view. A few are asked one by one (which
    also names them); for many, the strictest of all incidents is taken."""
    wanted = sorted({str(i) for i in ids if i})
    found: dict[str, dict[str, Any]] = {}
    if len(wanted) > 20:
        await _all_incidents_tlp(ask, doc)
        return found
    for one in wanted:
        incident = await ask.maybe(f"/api/incidents/{ask.seg(one)}")
        if incident is None:
            doc.tlp("red")  # it cannot be known
            continue
        doc.tlp(incident.get("tlp") or "amber")
        found[one] = incident
    return found


def _incident_name(found: dict[str, dict[str, Any]], incident_id: Any) -> str:
    if not incident_id:
        return "—"
    incident = found.get(str(incident_id))
    if incident is None:
        return f"id {incident_id}"
    return f"{number(incident.get('number'))} {incident.get('name') or ''}".strip()


def _took(start: Any, end: Any) -> str:
    """The seconds between two times of the API, or a dash."""
    try:
        first, last = (datetime.fromisoformat(str(t).replace("Z", "+00:00")) for t in (start, end))
        return f"{(last - first).total_seconds():.1f}"
    except (TypeError, ValueError):
        return "—"


# --- playbooks -------------------------------------------------------------------------


@view(
    "playbooks",
    "Automations, Playbooks: every playbook with whether it is on, its trigger, its version and its last run.",
    permission=("automation.run",),
    large=True,
)
async def playbooks(ask, params: dict[str, Any]) -> Doc:
    found = await ask("/api/automation/playbooks")
    rows = found.get("playbooks") or []
    doc = Doc(title="Playbooks", web_url="/automation/playbooks")
    doc.h(f"Playbooks ({len(rows)})", 1)
    doc.kv([("Automation is on", bool(found.get("enabled"))), ("Its worker answers", bool(found.get("workerAlive")))])
    doc.table(
        [
            "Name",
            "On",
            "Trigger",
            "Runs on",
            "Version",
            "Draft",
            "Last run (UTC)",
            "7 days done/failed/total",
            "Warnings",
            "Id",
        ],
        [
            [
                r.get("name"),
                bool(r.get("enabled")),
                r.get("trigger"),
                r.get("runsOn"),
                r.get("version"),
                bool(r.get("hasDraft")),
                f"{r['lastRun'].get('status')} {when(r['lastRun'].get('startedAt'))}" if r.get("lastRun") else None,
                "{done}/{failed}/{total}".format(**r["week"]) if r.get("week") else None,
                r.get("warnings"),
                r.get("id"),
            ]
            for r in rows
        ],
    )
    described = [r for r in rows if r.get("description")]
    if described:
        doc.h("What they are for")
        for r in described:
            doc.line(f"- **{cell(r.get('name'), 120)}:** {cell(r.get('description'), 400)}")
        doc.line()
    doc.data["playbooks"] = [
        {"id": r.get("id"), "name": r.get("name"), "enabled": r.get("enabled"), "version": r.get("version")}
        for r in rows
    ]
    for r in rows[:50]:
        doc.link("item", "playbook", r.get("id"), r.get("name"))
    doc.link("related", "playbook-runs", title="Runs")
    return doc


_WORDS = {
    "eq": "equals",
    "ne": "is not",
    "gt": "is greater than",
    "gte": "is at least",
    "lt": "is less than",
    "lte": "is at most",
    "contains": "contains",
    "in": "is in",
    "matches": "matches the pattern",
    "exists": "exists",
    "empty": "is empty",
}


def _condition(conditions: Any) -> str:
    if not isinstance(conditions, dict):
        return "(no condition)"
    key = "all" if "all" in conditions else "any"
    parts = []
    for item in conditions.get(key) or []:
        if not isinstance(item, dict):
            continue
        said = f"`{cell(item.get('left'), 120)}` {_WORDS.get(item.get('op'), cell(item.get('op'), 20))}"
        if item.get("op") not in ("exists", "empty"):
            said += f" `{cell(_scrub(item.get('right')), 120)}`"
        parts.append(said)
    return (" and " if key == "all" else " or ").join(parts) or "(no condition)"


def _seconds(value: Any) -> str:
    return f"{value} seconds" if isinstance(value, int) else cell(value, 40)


def _who(assignee: Any) -> str:
    if not isinstance(assignee, dict):
        return "anyone who works incidents"
    if assignee.get("owner"):
        return "the owner of the incident"
    if assignee.get("role"):
        return f"the role {cell(assignee['role'], 40)}"
    return f"the user {cell(assignee.get('user'), 80)}"


def _arguments(doc: Doc, args: Any) -> None:
    if not isinstance(args, dict) or not args:
        return
    args = _scrub(args)
    for name in sorted(args):
        value = args[name]
        text = value if isinstance(value, str) else None
        if text is not None and (len(text) > 300 or "\n" in text):
            doc.line(f"- Argument {cell(name, 80)}:").untrusted(text, "playbook argument", limit=1_500)
        else:
            doc.line(f"- Argument {cell(name, 80)}: {cell(value, 300)}")


def _describe_node(doc: Doc, node: dict, catalog: dict[str, Any], approval_default: bool) -> None:
    """What one node of a playbook does, in words."""
    kind = node.get("kind")
    config = node.get("config") if isinstance(node.get("config"), dict) else {}
    if config.get("phase"):
        doc.line(f"- Phase: {cell(config['phase'], 60)}")
    if kind == "trigger":
        ways = []
        if config.get("event"):
            ways.append(f"the event `{cell(config['event'], 60)}` happens")
        if config.get("cron"):
            ways.append(
                f"the schedule `{cell(config['cron'], 60)}` is due ({cell(config.get('timezone') or 'UTC', 60)})"
            )
        if config.get("webhook"):
            ways.append("a system outside calls it (webhook)")
        if config.get("manual"):
            ways.append("a person runs it by hand")
        doc.line(f"- Starts when {'; or '.join(ways) or 'nothing (it has no trigger set)'}.")
        if config.get("conditions"):
            doc.line(f"- Only if {_condition(config['conditions'])}.")
    elif kind == "condition":
        doc.line(f"- Asks whether {_condition(config)}.")
    elif kind == "for_each":
        doc.line(
            f"- Repeats the steps on its `each` port for every item of `{cell(config.get('items'), 200)}`"
            f" (at most {cell(config.get('max') or playbook_graph.EACH_MAX, 10)}), then goes on by `done`."
        )
    elif kind == "wait":
        if config.get("until"):
            doc.line(f"- Waits until {_condition(config['until'])}, at most {_seconds(config.get('timeout', 86400))}.")
        else:
            doc.line(f"- Waits {_seconds(config.get('seconds'))}.")
    elif kind == "approval":
        doc.line(f"- Asks a person to approve or refuse: {cell(config.get('question'), 400)}")
        if config.get("wait_seconds"):
            doc.line(f"- Waits {_seconds(config['wait_seconds'])}; then: {cell(config.get('on_expire', 'skip'), 20)}.")
    elif kind in ("task", "ask"):
        asked = config.get("title") if kind == "task" else config.get("question")
        verb = "Gives a task to" if kind == "task" else "Asks a question to"
        doc.line(f"- {verb} {_who(config.get('assignee'))}: {cell(asked, 400)}")
        if config.get("instructions"):
            doc.line(f"- Instructions: {cell(config['instructions'], 500)}")
        if config.get("choices"):
            doc.line(f"- Choices: {cell(config['choices'])}")
        if config.get("inputs"):
            doc.line(f"- Asks for: {cell([i.get('name') for i in config['inputs'] if isinstance(i, dict)])}")
        if config.get("fields"):
            doc.line(f"- Incident fields to fill: {cell(config['fields'])}")
        if config.get("due"):
            doc.line(f"- Due in: {cell(config['due'], 40)}")
        if config.get("timeout_seconds"):
            doc.line(f"- Waits {_seconds(config['timeout_seconds'])} for the answer.")
    elif kind == "action":
        action_id = str(config.get("action") or "")
        entry = next((e for e in catalog.get("nodes") or [] if e.get("id") == action_id), {})
        said = f"- Does `{cell(action_id, 100)}`"
        if entry.get("name"):
            said += f" ({cell(entry['name'], 100)})"
        doc.line(said + ".")
        if entry.get("description"):
            doc.line(f"- What the command does: {cell(entry['description'], 300)}")
        connector = entry.get("connector")
        if connector:
            known = (catalog.get("instances") or {}).get(connector) or []
            wanted = config.get("connection")
            named = next((i for i in known if wanted in (i.get("id"), i.get("name"))), None)
            if named is None and not wanted and len(known) == 1:
                named = known[0]
            instance = named.get("name") if named else wanted or "the only one that is on"
            doc.line(f"- Connector: {cell(connector, 80)}; instance: {cell(instance, 120)}")
        _arguments(doc, config.get("args"))
        approval = config.get("approval") if isinstance(config.get("approval"), dict) else {}
        if "ask" in approval:
            asks = "asks for approval first" if approval["ask"] else "does not ask for approval"
            doc.line(f"- It {asks}.")
        elif entry.get("changesOutside"):
            asks = "asks for approval first" if approval_default else "does not ask for approval"
            doc.line(f"- It changes something outside Nik and {asks}.")
    elif kind == "script":
        version = config.get("script_version")
        doc.line(
            f"- Runs the script `{cell(config.get('script'), 80)}`" + (f", version {version}." if version else ".")
        )
        _arguments(doc, config.get("args"))
    elif kind == "playbook":
        waits = "and waits for it" if config.get("wait", True) else "without waiting for it"
        doc.line(f"- Runs the playbook {cell(config.get('playbook'), 120)} {waits}.")
        _arguments(doc, config.get("args"))
    elif kind == "end":
        doc.line(f"- Ends the run as {cell(config.get('status', 'done'), 10)}.")
        if config.get("message"):
            doc.line(f"- Message: {cell(config['message'], 500)}")
    retry = config.get("on_error")
    if isinstance(retry, dict) and retry.get("mode") == "retry":
        doc.line(f"- If it fails it is tried again, up to {cell(retry.get('times'), 10)} times.")


def _ordered(shape: dict) -> list[str]:
    """The nodes in the order they are taken (as they are listed, for a draft that goes in a circle)."""
    return playbook_graph.topological(shape) or list(playbook_graph.nodes_of(shape))


def _write_graph(doc: Doc, shape: dict, catalog: dict[str, Any], approval_default: bool) -> None:
    nodes = playbook_graph.nodes_of(shape)
    if not nodes:
        doc.p("None.")
        return
    order = _ordered(shape)
    position = {node_id: n for n, node_id in enumerate(order, 1)}
    outgoing = playbook_graph.edges_from(shape)
    goes: dict[str, str] = {}
    for node_id in order:
        node = nodes[node_id]
        by_port: dict[str, list[str]] = {}
        for port, target in outgoing.get(node_id, []):
            if target in position:
                by_port.setdefault(port, []).append(f"step {position[target]} ({target})")
        ports = list(playbook_graph.ports_of(node))
        ports += sorted(p for p in by_port if p not in ports)
        said = []
        for port in ports:
            if port in by_port:
                said.append(f"{port} → {', '.join(sorted(by_port[port]))}")
            elif port == "error":
                said.append("error → the run fails")
            elif port not in ("overdue", "timeout"):
                said.append(f"{port} → ends here")
        goes[node_id] = "; ".join(said) or "the end"
    for node_id in order:
        node = nodes[node_id]
        doc.h(f"Step {position[node_id]}: {cell(node.get('name') or node_id, 120)} ({node_id}, {node.get('kind')})", 3)
        _describe_node(doc, node, catalog, approval_default)
        doc.line(f"- Then: {cell(goes[node_id], 500)}")
    doc.h("Numbered step list")
    doc.table(
        ["#", "Step id", "Kind", "Name", "Goes to"],
        [
            [position[i], i, nodes[i].get("kind"), nodes[i].get("name"), goes[i]]
            for i in order  # in the order they are taken
        ],
    )


@view(
    "playbook",
    "One playbook in words and as a numbered step list: its trigger, what each step does and where each way "
    "out leads, its limits and its versions. The id is the playbook's id.",
    of="playbook",
    params=(Param("version", "integer", False, "A saved version to describe instead of the one in use"),),
    permission=("automation.run",),
    large=True,
)
async def playbook(ask, playbook_id: str, params: dict[str, Any]) -> Doc:
    base = f"/api/automation/playbooks/{ask.seg(playbook_id)}"
    found = await ask(base)
    versions = await ask(f"{base}/versions")
    catalog = await ask("/api/automation/catalog")
    wanted = params.get("version")
    if wanted is not None:
        held = await ask(f"{base}/versions/{int(wanted)}")
        shape, which = held.get("graph"), f"version {held.get('version')}"
    elif found.get("graph"):
        shape, which = found["graph"], f"version {found.get('version')} (in use)"
    else:
        shape, which = found.get("draft"), "the draft (no version is saved yet)"
    name = found.get("name")
    doc = Doc(
        title=f"Playbook: {name}",
        web_url=f"/automation/playbooks/{playbook_id}",
        updated_at=found.get("updatedAt") or None,
    )
    doc.h(f"Playbook: {name}", 1)
    doc.kv(
        [
            ("Id", found.get("id")),
            ("Description", found.get("description")),
            ("On", bool(found.get("enabled"))),
            ("Built in", bool(found.get("builtin"))),
            ("Trigger", found.get("trigger")),
            ("Runs on", found.get("runsOn")),
            ("Version in use", found.get("version")),
            ("Has an unsaved draft", bool(found.get("hasDraft"))),
            ("Changed (UTC)", found.get("updatedAt")),
            ("Changed by", found.get("updatedBy")),
            ("Warnings", found.get("warnings")),
            ("Branches", [b.get("name") for b in found.get("branches") or []]),
        ]
    )
    doc.h(f"What it does, {which}")
    shape = shape if isinstance(shape, dict) else {}
    _write_graph(doc, shape, catalog, bool(found.get("approvalDefault")))
    if shape.get("inputs"):
        doc.h("Inputs").table(
            ["Name", "Type", "Required", "Default"],
            [
                [i.get("name"), i.get("type"), bool(i.get("required")), _scrub(i.get("default"))]
                for i in shape["inputs"]
            ],
        )
    if shape.get("outputs"):
        doc.h("Outputs").table(["Name", "From"], [[o.get("name"), o.get("from")] for o in shape["outputs"]])
    doc.h("Limits")
    doc.kv(
        [
            (
                "Hosts it may reach",
                "any host"
                if found.get("egressMode") == "any"
                else (found.get("egressHosts") or "only the hosts listed for every playbook"),
            ),
            ("Classes of data opened to it", found.get("dataAllow") or "none"),
            ("Runs an hour, at most", found.get("maxRunsPerHour")),
            ("One run at a time on the same object", bool(found.get("onePerObject"))),
            ("Longest run (seconds)", found.get("maxSeconds")),
            ("Asks before what changes something outside", bool(found.get("approvalDefault"))),
        ]
    )
    history = versions.get("versions") or []
    doc.h(f"Versions ({len(history)})")
    doc.table(
        ["Version", "Saved (UTC)", "By", "Steps", "Note"],
        [
            [v.get("version"), when(v.get("createdAt")), v.get("createdBy"), v.get("nodes"), v.get("note")]
            for v in history
        ],
        limit=30,
    )
    doc.data.update(
        {
            "id": found.get("id"),
            "enabled": found.get("enabled"),
            "version": found.get("version"),
            "steps": _ordered(shape),
        }
    )
    doc.link("list", "playbooks", title="All playbooks")
    doc.link("related", "playbook-runs", title="Runs")
    return doc


# --- runs and what waits ---------------------------------------------------------------


@view(
    "playbook-runs",
    "Automations, Runs: the runs of playbooks, newest first, with status, trigger, incident and times. "
    "Filter by playbook, status, incident or artifact.",
    params=(
        Param("playbook", "string", False, "The id of a playbook"),
        Param("status", "string", False, "running, waiting, interrupted, done, failed or stopped"),
        Param("incident", "string", False, "The id of an incident"),
        Param("artifact", "string", False, "The id of an artifact"),
        Param("limit", "integer", False, "How many runs (1 to 200)", 50),
        Param("offset", "integer", False, "How many to pass over", 0),
    ),
    permission=("automation.run",),
    large=True,
)
async def playbook_runs(ask, params: dict[str, Any]) -> Doc:
    limit, offset = _bounds(params)
    found = await ask(
        "/api/automation/runs",
        playbook=params.get("playbook"),
        status=params.get("status"),
        incident=params.get("incident"),
        artifact=params.get("artifact"),
        limit=limit,
        offset=offset,
    )
    rows = found.get("runs") or []
    doc = Doc(title="Runs of playbooks", web_url="/automation/runs")
    incidents = await _incidents_of(ask, doc, [r.get("incidentId") for r in rows])
    if any(not r.get("incidentId") for r in rows):
        await _all_incidents_tlp(ask, doc)
    doc.h("Runs of playbooks", 1)
    doc.kv(
        [
            ("Playbook", params.get("playbook")),
            ("Status", params.get("status")),
            ("Incident", params.get("incident")),
            ("Artifact", params.get("artifact")),
            ("Shown", f"{len(rows)} from {offset + 1}" if rows else "none"),
            ("Matching in all", found.get("total")),
        ]
    )
    doc.table(
        [
            "Playbook",
            "Status",
            "Dry run",
            "Trigger",
            "Started by",
            "Incident",
            "Started (UTC)",
            "Took (s)",
            "Error",
            "Run id",
        ],
        [
            [
                r.get("playbook"),
                "interrupted by a restart" if r.get("interrupted") else r.get("status"),
                bool(r.get("dryRun")),
                r.get("trigger"),
                r.get("startedBy"),
                _incident_name(incidents, r.get("incidentId")),
                when(r.get("startedAt")),
                _took(r.get("startedAt"), r.get("finishedAt")),
                _scrub(r.get("error")),
                r.get("id"),
            ]
            for r in rows
        ],
        limit=limit,
    )
    doc.data["runs"] = [{k: r.get(k) for k in ("id", "playbookId", "status", "incidentId", "startedAt")} for r in rows]
    doc.data["total"] = found.get("total")
    for r in rows[:50]:
        doc.link("item", "playbook-run", r.get("id"), f"{r.get('playbook')} {r.get('startedAt')}")
    return doc


@view(
    "playbook-run",
    "One run of a playbook: status, trigger, incident, every step with its status, duration, what went in and "
    "came out, errors, and what waits for a person. The id is the run's id.",
    of="run",
    permission=("automation.run",),
    large=True,
)
async def playbook_run(ask, run_id: str, params: dict[str, Any]) -> Doc:
    run = await ask(f"/api/automation/runs/{ask.seg(run_id)}")
    incident_id = run.get("incidentId")
    doc = Doc(title=f"Run of {run.get('playbook')}", web_url=f"/automation/runs/{run_id}")
    incidents = await _incidents_of(ask, doc, [incident_id])
    if not incident_id:
        await _all_incidents_tlp(ask, doc)
    nodes = playbook_graph.nodes_of(run.get("graph") or {})

    def name_of(node_id: Any) -> str:
        return (nodes.get(node_id) or {}).get("name") or str(node_id)

    steps = run.get("steps") or []
    doc.h(f"Run of {run.get('playbook') or 'a deleted playbook'}", 1)
    doc.kv(
        [
            ("Run id", run.get("id")),
            ("Status", "interrupted by a restart" if run.get("interrupted") else run.get("status")),
            ("Playbook id", run.get("playbookId")),
            ("Version", run.get("version")),
            ("Trigger", run.get("trigger")),
            ("Started by", run.get("startedBy")),
            ("Dry run (nothing sent)", bool(run.get("dryRun"))),
            ("Object", " ".join(str(run.get(k) or "") for k in ("objectKind", "objectId")).strip()),
            ("Incident", _incident_name(incidents, incident_id) if incident_id else None),
            ("Incident id", incident_id),
            ("Started (UTC)", run.get("startedAt")),
            ("Ended (UTC)", run.get("finishedAt")),
            ("Took (seconds)", _took(run.get("startedAt"), run.get("finishedAt")) if run.get("finishedAt") else None),
        ]
    )
    if run.get("error"):
        doc.line("Error of the run:").untrusted(_scrub(run["error"]), "run error")
    waiting = [a for a in run.get("approvals") or [] if a.get("status") == "waiting"]
    open_tasks: list[dict] = []
    if any(s.get("status") == "waiting" and s.get("waiting") == "task" for s in steps):
        found = await ask.maybe("/api/tasks", which="all", status="open", incident=incident_id, limit=500)
        open_tasks = [t for t in (found or {}).get("tasks") or [] if t.get("runId") == run.get("id")]
    cut = [s for s in steps if s.get("status") == "interrupted"]
    doc.h(f"Waiting for a person ({len(waiting) + len(open_tasks) + len(cut)})")
    if not (waiting or open_tasks or cut):
        doc.p("None.")
    for a in waiting:
        doc.line(f"- Approval at step {cell(name_of(a.get('node')), 120)}, asked {when(a.get('askedAt'))} (UTC):")
        doc.untrusted(a.get("question") or "", "approval question")
        _payload(doc, "What it is about", a.get("detail"), "approval detail")
    for t in open_tasks:
        doc.line(f"- {cell(t.get('kind'), 20)} for {cell(t.get('for'), 100)}, asked {when(t.get('createdAt'))} (UTC):")
        doc.untrusted(t.get("title") or "", "task title")
    for s in cut:
        doc.line(
            f"- Step {cell(name_of(s.get('node')), 120)} was interrupted by a restart: a person has to say "
            "whether it happened."
        )
    doc.h(f"Steps ({len(steps)})")
    doc.table(
        ["#", "Step", "Node id", "Kind", "Status", "Way out", "Try", "Item", "Started (UTC)", "Took (s)"],
        [
            [
                n,
                name_of(s.get("node")),
                s.get("node"),
                s.get("kind"),
                s.get("status"),
                s.get("port"),
                f"{s.get('attempt')} of {s.get('maxAttempts')}" if (s.get("maxAttempts") or 1) > 1 else None,
                s["itemIndex"] + 1 if isinstance(s.get("itemIndex"), int) else None,
                when(s.get("startedAt")),
                _took(s.get("startedAt"), s.get("finishedAt")) if s.get("finishedAt") else None,
            ]
            for n, s in enumerate(steps, 1)
        ],
    )
    if steps:
        doc.h("What each step did")
    for n, step in enumerate(steps[:80], 1):
        doc.h(f"{n}. {cell(name_of(step.get('node')), 120)} ({cell(step.get('status'), 20)})", 3)
        _payload(doc, "Error", step.get("error"), "step error")
        _payload(doc, "Sent" if not run.get("dryRun") else "Would have sent", step.get("request"), "step request")
        _payload(doc, "Went in", step.get("input"), "step input")
        _payload(doc, "Came out", step.get("output"), "step output")
        _payload(doc, "Log", step.get("log"), "step log")
        for restart in step.get("restarts") or []:
            doc.line(f"- Restart: {cell(restart.get('what'), 30)} at {when(restart.get('at'))}")
    if len(steps) > 80:
        doc.p(f"The details of {len(steps) - 80} more steps are not written.")
    answered = [a for a in run.get("approvals") or [] if a.get("status") != "waiting"]
    if answered:
        doc.h(f"Approvals answered ({len(answered)})")
        doc.table(
            ["Question", "Answer", "By", "At (UTC)", "Comment"],
            [
                [
                    a.get("question"),
                    a.get("status"),
                    a.get("answeredBy"),
                    when(a.get("answeredAt")),
                    a.get("comment"),
                ]
                for a in answered
            ],
        )
    doc.data.update(
        {
            "id": run.get("id"),
            "status": run.get("status"),
            "playbookId": run.get("playbookId"),
            "incidentId": incident_id,
            "startedAt": run.get("startedAt"),
            "finishedAt": run.get("finishedAt"),
            "waiting": len(waiting) + len(open_tasks) + len(cut),
        }
    )
    if run.get("playbookId"):
        doc.link("parent", "playbook", run["playbookId"], run.get("playbook"))
    if incident_id:
        doc.link("incident", "incident.summary", incident_id)
        doc.link("related", "incident.automation", incident_id, "Automation of the incident")
    return doc


@view(
    "approvals",
    "Automations, Approvals: what waits for a person (approvals, questions and tasks of runs, interrupted "
    "steps), for which run and incident, asked when and by which step, and what was answered lately.",
    permission=("automation.run",),
    large=True,
)
async def approvals(ask, params: dict[str, Any]) -> Doc:
    waiting = await ask("/api/automation/approvals", status="waiting", limit=100)
    lately = await ask("/api/automation/approvals", status="all", limit=50)
    tasks = await ask.maybe("/api/tasks", which="all", status="open", limit=500)
    stuck = await ask("/api/automation/runs", status="interrupted", limit=50)
    asked = waiting.get("approvals") or []
    answered = [a for a in lately.get("approvals") or [] if a.get("status") != "waiting"]
    from_runs = [t for t in (tasks or {}).get("tasks") or [] if t.get("runId")]
    cut = stuck.get("runs") or []
    doc = Doc(title="What waits for a person", web_url="/automation/approvals")
    rows = [*asked, *answered, *from_runs, *cut]
    incidents = await _incidents_of(ask, doc, [r.get("incidentId") for r in rows])
    if any(not r.get("incidentId") for r in rows):
        await _all_incidents_tlp(ask, doc)
    doc.h("What waits for a person", 1)
    doc.h(f"Approvals waiting ({len(asked)} of {waiting.get('waiting', len(asked))})")
    if not asked:
        doc.p("None.")
    for a in asked:
        doc.line(
            f"- Approval {cell(a.get('id'), 40)}: playbook {cell(a.get('playbook'), 120)}, step "
            f"{cell(a.get('node'), 40)}, incident {cell(_incident_name(incidents, a.get('incidentId')), 120)}, "
            f"asked {when(a.get('askedAt'))} (UTC), expires {when(a.get('expiresAt'))}, run {cell(a.get('runId'), 40)}"
        )
        doc.untrusted(a.get("question") or "", "approval question")
        _payload(doc, "What it is about", a.get("detail"), "approval detail", 1_000)
    doc.h(f"Questions and tasks of runs ({len(from_runs)})")
    if tasks is None:
        doc.p("Tasks cannot be read with these permissions.")
    else:
        doc.table(
            ["Kind", "Asked", "For", "Status", "Incident", "Asked (UTC)", "Due (UTC)", "Run id", "Task id"],
            [
                [
                    t.get("kind"),
                    t.get("title"),
                    t.get("for"),
                    t.get("status"),
                    _incident_name(incidents, t.get("incidentId")),
                    when(t.get("createdAt")),
                    when(t.get("dueAt")),
                    t.get("runId"),
                    t.get("id"),
                ]
                for t in from_runs
            ],
            limit=100,
        )
    doc.h(f"Steps a restart interrupted ({len(cut)})")
    doc.table(
        ["Playbook", "Incident", "Started (UTC)", "Run id"],
        [
            [
                r.get("playbook"),
                _incident_name(incidents, r.get("incidentId")),
                when(r.get("startedAt")),
                r.get("id"),
            ]
            for r in cut
        ],
    )
    doc.h(f"Answered lately ({len(answered)})")
    doc.table(
        ["Question", "Answer", "Playbook", "By", "At (UTC)", "Comment", "Run id"],
        [
            [
                a.get("question"),
                a.get("status"),
                a.get("playbook"),
                a.get("answeredBy"),
                when(a.get("answeredAt")),
                a.get("comment"),
                a.get("runId"),
            ]
            for a in answered
        ],
    )
    doc.data.update(
        {
            "approvals": [{k: a.get(k) for k in ("id", "runId", "incidentId", "askedAt")} for a in asked],
            "tasks": [t.get("id") for t in from_runs],
            "interrupted": [r.get("id") for r in cut],
        }
    )
    run_ids = dict.fromkeys(r for r in [*(a.get("runId") for a in asked), *(t.get("runId") for t in from_runs)] if r)
    for run_id in [*run_ids, *(r.get("id") for r in cut)][:50]:
        doc.link("item", "playbook-run", run_id)
    doc.link("related", "tasks", title="Tasks")
    return doc


# --- scripts ---------------------------------------------------------------------------


@view(
    "scripts",
    "Automations, Scripts: every script with its name, description, version and whether it has a draft.",
    permission=("automation.edit",),
)
async def scripts(ask, params: dict[str, Any]) -> Doc:
    found = await ask("/api/automation/scripts")
    rows = found.get("scripts") or []
    doc = Doc(title="Scripts", web_url="/automation/scripts")
    doc.h(f"Scripts ({len(rows)})", 1)
    doc.kv([("A sandbox to run them in is configured", bool(found.get("sandbox")))])
    doc.table(
        ["Name", "Version", "Draft", "Built in", "Changed (UTC)", "Description", "Id"],
        [
            [
                r.get("name"),
                r.get("version"),
                bool(r.get("hasDraft")),
                bool(r.get("builtin")),
                when(r.get("updatedAt")),
                r.get("description"),
                r.get("id"),
            ]
            for r in rows
        ],
    )
    doc.data["scripts"] = [{k: r.get(k) for k in ("id", "name", "version")} for r in rows]
    for r in rows[:50]:
        doc.link("item", "script", r.get("id"), r.get("name"))
    return doc


@view(
    "script",
    "One script of automation: its description, arguments, outputs, code, versions and the playbooks that use "
    "it. The id is the script's id.",
    of="script",
    params=(Param("version", "integer", False, "A saved version to show instead of the one in use"),),
    permission=("automation.edit",),
    large=True,
)
async def script(ask, script_id: str, params: dict[str, Any]) -> Doc:
    base = f"/api/automation/scripts/{ask.seg(script_id)}"
    found = await ask(base)
    if params.get("version") is not None:
        shown = await ask(f"{base}/versions/{int(params['version'])}")
        which = f"version {shown.get('version')}"
    elif found.get("current"):
        shown, which = found["current"], f"version {found['current'].get('version')} (in use)"
    else:
        shown, which = found.get("draft") or {}, "the draft (no version is saved yet)"
    doc = Doc(
        title=f"Script: {found.get('name')}",
        web_url=f"/automation/scripts/{script_id}",
        updated_at=found.get("updatedAt") or None,
    )
    doc.h(f"Script: {found.get('name')}", 1)
    doc.kv(
        [
            ("Id", found.get("id")),
            ("Description", found.get("description")),
            ("Built in", bool(found.get("builtin"))),
            ("Shown", which),
            ("Has a draft", bool(found.get("hasDraft"))),
            ("Used by", found.get("usedBy")),
        ]
    )
    for title, key in (("Arguments", "arguments"), ("Outputs", "outputs")):
        items = shown.get(key) or []
        doc.h(f"{title} ({len(items)})")
        doc.table(
            ["Name", "Type", "Required", "Description"],
            [[i.get("name"), i.get("type"), bool(i.get("required")), i.get("description")] for i in items],
        )
    doc.h("Code")
    code = str(shown.get("code") or "")
    if len(code) > 20_000:
        code = code[:20_000] + f"\n# [… {len(code) - 20_000} more characters not shown]"
    doc.code(_scrub(code), "python") if code else doc.p("None.")
    test = shown.get("testResult") or {}
    if test:
        doc.kv([("The test passed when saved", bool(test.get("passed")))])
    history = found.get("versions") or []
    doc.h(f"Versions ({len(history)})")
    doc.table(
        ["Version", "Saved (UTC)", "By"],
        [[v.get("version"), when(v.get("createdAt")), v.get("createdBy")] for v in history],
        limit=30,
    )
    doc.data.update({"id": found.get("id"), "name": found.get("name"), "version": found.get("version")})
    doc.link("list", "scripts", title="All scripts")
    return doc


# --- playground ------------------------------------------------------------------------


@view(
    "playground",
    "The Playground: the commands the caller ran outside any incident, their results and their own notes.",
    params=(Param("limit", "integer", False, "The last entries to show (1 to 100)", 30),),
    permission=("automation.run",),
    large=True,
)
async def playground(ask, params: dict[str, Any]) -> Doc:
    limit, _ = _bounds(params, 30, 100)
    found = await ask("/api/playground", limit=limit)
    entries = found.get("entries") or []
    doc = Doc(title="Playground", web_url="/playground")
    results = [e for e in entries if e.get("kind") in ("result", "error")]
    if results:
        await _all_incidents_tlp(ask, doc)
    # The route of one entry gives what its step got and gave: asked for the newest results only.
    detailed = {e.get("id") for e in results[-30:]}
    doc.h(f"Playground: the last entries ({len(entries)}), oldest first", 1)
    if not entries:
        doc.p("None.")
    for entry in entries:
        body = entry.get("body") or {}
        kind = entry.get("kind")
        head = f"- {when(entry.get('at'))} (UTC) {cell(kind, 20)}"
        if kind == "command":
            doc.line(f"{head}: {cell(_scrub(body.get('line')), 500)}")
        elif kind == "note":
            doc.line(f"{head}:").untrusted(body.get("text") or "", "note")
        else:
            doc.line(f"{head} of {cell(body.get('title'), 120)}")
            _payload(doc, "Error", body.get("error"), "command error")
            if entry.get("id") in detailed:
                one = await ask.maybe(f"/api/playground/{ask.seg(entry['id'])}")
                step = (one or {}).get("step") or {}
                _payload(doc, "Result", step.get("output"), "command output", 3_000)
    doc.data["entries"] = [{k: e.get(k) for k in ("id", "kind", "at", "runId")} for e in entries]
    for run_id in [e.get("runId") for e in entries if e.get("runId")][-30:]:
        doc.link("item", "playbook-run", run_id)
    return doc


# --- dashboards ------------------------------------------------------------------------

_ASKING = ("number", "trend", "bar", "stacked_bar", "pie", "top", "duration", "gauge")
_TIME_FIELD = {
    "incidents": "created",
    "artifacts": "created",
    "indicators": "firstSeen",
    "tasks": "created",
    "runs": "started",
    "approvals": "asked",
    "audit": "at",
}


@view(
    "dashboards",
    "The dashboards the caller sees: Nik's, their own and those shared with them.",
)
async def dashboards(ask, params: dict[str, Any]) -> Doc:
    found = await ask("/api/dashboards")
    rows = found.get("dashboards") or []
    doc = Doc(title="Dashboards", web_url="/dashboards")
    doc.h(f"Dashboards ({len(rows)})", 1)
    doc.table(
        ["Name", "Description", "Owner", "Built in", "Shared", "Widgets", "Time range", "Id"],
        [
            [
                r.get("name"),
                r.get("description"),
                r.get("owner"),
                bool(r.get("builtin")),
                bool(r.get("shared")),
                r.get("widgetCount"),
                r.get("timeRange"),
                r.get("id"),
            ]
            for r in rows
        ],
    )
    doc.data["dashboards"] = [{"id": r.get("id"), "name": r.get("name")} for r in rows]
    for r in rows[:50]:
        doc.link("item", "dashboard", r.get("id"), r.get("name"))
    return doc


def _widget_query(widget: dict, board: dict) -> str:
    own = str(widget.get("query") or "").strip()
    options = widget.get("options") or {}
    wide = str(board.get("filter") or "").strip()
    if not wide or board.get("filterEntity") != widget.get("entity") or options.get("ignoreFilter"):
        return own
    return f"({own}) ({wide})" if own else wide


def _figure(value: Any) -> str:
    if value is None:
        return "—"
    if isinstance(value, float):
        return f"{value:.2f}".rstrip("0").rstrip(".")
    return str(value)


def _row_value(item: dict, name: str) -> Any:
    for key in (name, f"{name}At", f"{name}Id"):
        if item.get(key) is not None:
            return item[key]
    if name == "owner":
        return item.get("assignee")
    value = (item.get("fields") or {}).get(name.removeprefix("field."))
    return value.get("value", value) if isinstance(value, dict) else value


async def _widget(ask, doc: Doc, widget: dict, board: dict, span: str) -> dict[str, Any] | None:
    """The data one widget shows now, written under its title; what to keep of it in ``data``."""
    kind = widget.get("type")
    options = widget.get("options") or {}
    entity = widget.get("entity")
    ranged = span and span != "all" and not options.get("ignoreRange")
    time_field = options.get("timeField") or _TIME_FIELD.get(entity)
    if kind == "text":
        doc.untrusted(options.get("text") or "", "dashboard note")
        return None
    if kind == "storage":
        doc.p("Storage is not shown to a model.")
        return None
    if kind == "fetch":
        found = await ask("/api/fetch")
        doc.table(
            ["Instance", "Connector", "State", "Last fetch (UTC)"],
            [
                [i.get("connection"), i.get("connector"), i.get("state"), when(i.get("lastAt"))]
                for i in found.get("instances") or []
            ],
        )
        return None
    if kind == "table":
        query = _widget_query(widget, board)
        if ranged and time_field:
            since = f"{time_field}:>=now-{'52w' if span == '1y' else span}"
            query = f"({query}) ({since})" if query else since
        found = await ask.post("/api/query", {"entity": entity, "query": query, "limit": options.get("limit", 10)})
        columns = options.get("columns") or ["name"]
        items = found.get("items") or []
        doc.table(
            [*columns, "Id"],
            [[*(_scrub(_row_value(i, c)) for c in columns), i.get("id")] for i in items],
            total=found.get("total"),
        )
        return {"total": found.get("total")}
    if kind not in _ASKING:
        doc.p("This kind of widget cannot be shown here.")
        return None
    body = {
        "entity": entity,
        "query": _widget_query(widget, board),
        "groupBy": widget.get("groupBy") or [],
        "measure": widget.get("measure") or "count",
        "limit": 100 if kind in ("trend", "stacked_bar") else options.get("limit") or (8 if kind == "pie" else 10),
    }
    if ranged:
        body["timeField"], body["timeRange"] = time_field, span
        if options.get("compare"):
            body["compare"] = "previous"
    found = await ask.post("/api/query/aggregate", body)
    columns = found.get("columns") or []
    seconds = " (seconds)" if "duration(" in str(body["measure"]) else ""
    if len(columns) <= 1:
        previous = found.get("previous") or {}
        doc.kv(
            [
                (f"Value{seconds}", _figure(found.get("total"))),
                ("Period before", _figure(previous.get("total")) if previous else None),
                ("Target", options.get("target") if kind == "gauge" else None),
            ]
        )
    else:
        names = [c.get("name") for c in columns]
        names[-1] = f"{names[-1]}{seconds}"
        doc.table(
            names,
            [
                [*(k if k not in (None, "") else "(none)" for k in row[:-1]), _figure(row[-1])]
                for row in found.get("rows") or []
            ],
            limit=100,
        )
        doc.line(f"Total: {_figure(found.get('total'))}").line()
        if found.get("more"):
            doc.p(f"{found['more']} more groups are not shown.")
    if found.get("truncated"):
        doc.p("Worked out from the first 100,000 rows that match.")
    return {"total": found.get("total")}


@view(
    "dashboard",
    "One dashboard: each widget with its title, its query and the data it shows now, as a table. "
    "The id is the dashboard's id.",
    of="dashboard",
    params=(Param("range", "string", False, "A time range instead of the dashboard's: 24h, 7d, 30d, 90d, 1y, all"),),
    large=True,
)
async def dashboard(ask, dashboard_id: str, params: dict[str, Any]) -> Doc:
    board = await ask(f"/api/dashboards/{ask.seg(dashboard_id)}")
    span = params.get("range") or board.get("timeRange") or "all"
    doc = Doc(
        title=f"Dashboard: {board.get('name')}",
        web_url=f"/dashboards/{dashboard_id}",
        updated_at=board.get("updatedAt") or None,
    )
    widgets = sorted(board.get("widgets") or [], key=lambda w: (w.get("y", 0), w.get("x", 0), str(w.get("id"))))
    if any(w.get("type") in (*_ASKING, "table") for w in widgets):
        await _all_incidents_tlp(ask, doc)
    doc.h(f"Dashboard: {board.get('name')}", 1)
    doc.kv(
        [
            ("Id", board.get("id")),
            ("Description", board.get("description")),
            ("Time range", span),
            ("Filter", f"{board.get('filterEntity')}: {board['filter']}" if board.get("filter") else None),
        ]
    )
    doc.h(f"Widgets ({len(widgets)})")
    if not widgets:
        doc.p("None.")
    values = []
    for index, widget in enumerate(widgets):
        doc.h(f"{widget.get('title') or widget.get('type')} ({widget.get('type')})", 3)
        doc.kv(
            [
                ("Counts", widget.get("entity")),
                ("Query", widget.get("query")),
                ("Grouped by", widget.get("groupBy")),
                ("Measure", widget.get("measure")),
            ]
        )
        if index >= 30:
            doc.p("Not worked out: the view computes 30 widgets at most.")
            continue
        try:
            kept = await _widget(ask, doc, widget, board, span)
        except ViewError as error:
            doc.p(
                "Your roles do not let you see this."
                if error.status == 403
                else f"This could not be read: {cell(error.message, 300)}"
            )
            continue
        if kept:
            values.append({"widget": widget.get("id"), **kept})
    doc.data.update({"id": board.get("id"), "range": span, "values": values})
    doc.link("list", "dashboards", title="All dashboards")
    return doc


# --- connectors ------------------------------------------------------------------------


@view(
    "connectors",
    "Settings, Connectors: the installed connectors with version, whether verified, and their commands.",
    params=(Param("connector", "string", False, "The id of one connector"),),
    permission=("connectors.manage",),
    large=True,
)
async def connectors(ask, params: dict[str, Any]) -> Doc:
    found = await ask("/api/automation/connectors")
    rows = found.get("connectors") or []
    if params.get("connector"):
        rows = [r for r in rows if r.get("id") == params["connector"]]
    doc = Doc(title="Connectors", web_url="/settings/automation/connectors")
    doc.h(f"Connectors ({len(rows)})", 1)
    doc.table(
        ["Id", "Name", "Version", "Verified", "Built in", "Instances", "Instances on", "Fetches"],
        [
            [
                r.get("id"),
                r.get("name"),
                r.get("version"),
                bool(r.get("verified")),
                bool(r.get("builtin")),
                r.get("instances"),
                r.get("instancesOn"),
                bool(r.get("fetch")),
            ]
            for r in rows
        ],
    )
    for connector in rows:
        commands = connector.get("commands") or []
        doc.h(f"{connector.get('name')} ({connector.get('id')}): commands ({len(commands)})")
        if connector.get("description"):
            doc.line(cell(connector["description"], 500)).line()
        doc.table(
            ["Command", "Changes outside", "Arguments (* required)", "Description"],
            [
                [
                    f"{connector.get('id')}.{c.get('name')}",
                    bool(c.get("changesOutside")),
                    [f"{a.get('name')}{'*' if a.get('required') else ''}" for a in c.get("arguments") or []],
                    c.get("description"),
                ]
                for c in commands
            ],
        )
    doc.data["connectors"] = [{k: r.get(k) for k in ("id", "version", "instancesOn")} for r in rows]
    doc.link("related", "connector-instances", title="Instances")
    return doc


@view(
    "connector-instances",
    "The instances of the connectors: name, connector, whether on and its health (last test, fetching). "
    "Never their addresses or secrets.",
    permission=("connectors.manage", "automation.run", "automation.edit"),
)
async def connector_instances(ask, params: dict[str, Any]) -> Doc:
    found = await ask("/api/automation/instances")
    rows = found.get("instances") or []
    doc = Doc(title="Connector instances", web_url="/settings/automation/connectors")
    doc.h(f"Connector instances ({len(rows)})", 1)
    out = []
    for r in rows:
        test, fetch = r.get("lastTest"), r.get("fetch")
        out.append(
            [
                r.get("name"),
                r.get("connectorName") or r.get("connector"),
                bool(r.get("enabled")),
                None
                if "lastTest" not in r
                else "never"
                if not test
                else f"{'ok' if test.get('ok') else 'failed ' + str(test.get('status') or '')} {when(test.get('at'))}",
                None if not fetch else fetch.get("state"),
                when(fetch.get("lastAt")) if fetch and fetch.get("lastAt") else None,
                (fetch.get("mirror") or {}).get("direction") if fetch else None,
                r.get("id"),
            ]
        )
    doc.table(
        ["Name", "Connector", "On", "Last test (UTC)", "Fetching", "Last fetch (UTC)", "Mirrors", "Id"],
        out,
    )
    if rows and "lastTest" not in rows[0]:
        doc.p("Health is shown to who may manage connectors.")
    doc.data["instances"] = [{k: r.get(k) for k in ("id", "name", "connector", "enabled")} for r in rows]
    doc.link("related", "connectors", title="Connectors")
    return doc


# --- health and workers ----------------------------------------------------------------

# What the health page sums up of pages a model is not let into.
_NOT_HEALTH = ("disk.", "backup.", "recovery.", "signin.", "keys.", "store.")
_NOT_GROUPS = ("Disk", "Backups", "Recovery", "Sign-in", "Keys and encryption")


@view(
    "health",
    "Settings, Health: whether the server is well, row by row (value, state, since, what to do). Rows about "
    "storage, backups, sign-in and keys are left out.",
    permission=("admin",),
)
async def health(ask, params: dict[str, Any]) -> Doc:
    found = await ask("/api/health/details")
    rows = [
        r
        for r in found.get("rows") or []
        if not str(r.get("id")).startswith(_NOT_HEALTH)
        and r.get("group") not in _NOT_GROUPS
        and "backup" not in str(r.get("label")).lower()
    ]
    left = len(found.get("rows") or []) - len(rows)
    doc = Doc(title="Health", web_url="/settings/system/health")
    doc.h(f"Health ({len(rows)} rows)", 1)
    states = {s: sum(1 for r in rows if r.get("state") == s) for s in ("fine", "attention", "problem", "unknown")}
    doc.kv([(s, n) for s, n in states.items()])
    # No "watched at" and no live measure beside the rows: the rows are what the screen lists.
    doc.table(
        ["Group", "Row", "Value", "State", "In this state since (UTC)", "Detail"],
        [
            [
                r.get("group"),
                r.get("label"),
                _scrub(r.get("value")),
                r.get("state"),
                when(r.get("since")),
                _scrub(r.get("detail")),
            ]
            for r in rows
        ],
    )
    if left:
        doc.p(f"{left} rows about storage, backups, sign-in and keys are not shown to a model.")
    doc.data.update({"states": states, "attention": [r.get("id") for r in rows if r.get("state") != "fine"]})
    return doc


@view(
    "workers",
    "Settings, Workers: the automation worker and the analysis workers, and whether each one answers.",
    permission=("admin",),
)
async def workers(ask, params: dict[str, Any]) -> Doc:
    found = await ask("/api/workers")
    rows = found.get("workers") or []
    doc = Doc(title="Workers", web_url="/settings/system/workers")
    doc.h(f"Workers ({len(rows)})", 1)

    def state(w: dict) -> str:
        if not w.get("configured"):
            return "not configured"
        return {"up": "answering", "failing": "not answering", "down": "down"}.get(w.get("state"), "not checked yet")

    doc.table(
        ["Worker", "State", "Since (UTC)", "What waits for it"],
        [[w.get("label"), state(w), when(w.get("since")), w.get("waits")] for w in rows],
    )
    doc.data["workers"] = [{"id": w.get("id"), "state": state(w)} for w in rows]
    return doc


# --- rule sets -------------------------------------------------------------------------


@view(
    "sigma-rules",
    "Settings, Sigma rules: the detection rules with level, status, product, pack and whether on. Filterable.",
    params=(
        Param("q", "string", False, "Words of the title, the id, the name or the author"),
        Param("pack", "string", False, "A pack id, `nik`, or `-` for the rules written here"),
        Param("level", "integer", False, "The lowest level, 1 to 5"),
        Param("status", "string", False, "stable, test, experimental, deprecated"),
        Param("enabled", "string", False, "true or false"),
        Param("product", "string", False, "windows, linux…"),
        Param("category", "string", False, "process_creation…"),
        Param("limit", "integer", False, "How many rules (1 to 200)", 100),
        Param("offset", "integer", False, "How many to pass over", 0),
    ),
    large=True,
)
async def sigma_rules(ask, params: dict[str, Any]) -> Doc:
    limit, offset = _bounds(params, 100)
    enabled = params.get("enabled")
    found = await ask(
        "/api/sigma/rules",
        q=params.get("q"),
        pack=params.get("pack"),
        level=params.get("level"),
        status=params.get("status"),
        enabled=None if enabled is None else str(enabled).lower() in ("1", "true", "yes", "on"),
        product=params.get("product"),
        category=params.get("category"),
        limit=limit,
        offset=offset,
    )
    summary = await ask("/api/sigma/rules/summary")
    rows = found.get("rules") or []
    doc = Doc(title="Sigma rules", web_url="/settings/rules/sigma")
    doc.h("Sigma rules", 1)
    doc.kv(
        [
            ("In all", summary.get("total")),
            ("On", summary.get("enabled")),
            ("Nik can run", summary.get("supported")),
            ("Not yet read by the worker", summary.get("unchecked")),
            ("Matching", found.get("total")),
            ("Shown", f"{len(rows)} from {offset + 1}" if rows else "none"),
        ]
    )
    packs = summary.get("packs") or []
    doc.h(f"Packs ({len(packs)})")
    doc.table(["Pack", "Id", "Rules", "On"], [[p.get("name"), p.get("id"), p.get("total"), p.get("on")] for p in packs])
    doc.h("Rules")
    doc.table(
        ["Title", "Level", "Status", "Product", "Category", "Pack", "On", "Runs", "Id"],
        [
            [
                r.get("title") or r.get("name"),
                r.get("levelName"),
                r.get("status"),
                r.get("product"),
                r.get("category"),
                r.get("pack"),
                bool(r.get("enabled")),
                bool(r.get("supported")),
                r.get("id"),
            ]
            for r in rows
        ],
        limit=limit,
    )
    doc.data.update({"total": found.get("total"), "ids": [r.get("id") for r in rows]})
    for r in rows[:50]:
        doc.link("item", "sigma-rule", r.get("id"), r.get("title"))
    return doc


@view(
    "sigma-rule",
    "One Sigma rule: its facts and its text (written by whoever made the rule). The id is the rule's id.",
    of="rule",
)
async def sigma_rule(ask, rule_id: str, params: dict[str, Any]) -> Doc:
    rule = await ask(f"/api/sigma/rules/{ask.seg(rule_id)}")
    doc = Doc(
        title=f"Sigma rule: {rule.get('title') or rule.get('name')}",
        web_url="/settings/rules/sigma",
        updated_at=rule.get("updatedAt") or None,
    )
    doc.h(f"Sigma rule: {rule.get('title') or rule.get('name')}", 1)
    doc.kv(
        [
            ("Id", rule.get("id")),
            ("Author", rule.get("author")),
            ("Level", rule.get("levelName")),
            ("Status", rule.get("status")),
            ("Kind", rule.get("kind")),
            ("Product", rule.get("product")),
            ("Category", rule.get("category")),
            ("Service", rule.get("service")),
            ("Tags", rule.get("tags")),
            ("Pack", rule.get("pack") or "written here"),
            ("On", bool(rule.get("enabled"))),
            ("Nik can run it", bool(rule.get("supported"))),
            ("Why not", rule.get("reason")),
            ("Changed from the pack's text", bool(rule.get("edited"))),
        ]
    )
    doc.h("Rule").untrusted(rule.get("source") or "", "sigma rule")
    doc.data.update({"id": rule.get("id"), "level": rule.get("level"), "enabled": rule.get("enabled")})
    doc.link("list", "sigma-rules", title="All Sigma rules")
    return doc


@view(
    "yara-rules",
    "Settings, YARA rules: the rule sets added here (name, whether on, rules in each) and the built-in files.",
    permission=("read", "rules.manage"),
)
async def yara_rules(ask, params: dict[str, Any]) -> Doc:
    found = await ask("/api/yara-rules")
    rows, builtin = found.get("rules") or [], found.get("builtin") or []
    doc = Doc(title="YARA rules", web_url="/settings/rules/yara")
    doc.h(f"YARA rule sets added here ({len(rows)})", 1)
    doc.table(
        ["Name", "On", "Rules", "Rule names", "Added by", "Changed (UTC)"],
        [
            [
                r.get("name"),
                bool(r.get("enabled")),
                len(r.get("ruleNames") or []),
                r.get("ruleNames"),
                r.get("createdBy"),
                when(r.get("updatedAt")),
            ]
            for r in rows
        ],
    )
    doc.h(f"Built-in rule files ({len(builtin)})")
    doc.table(
        ["File", "Rules", "Rule names"],
        [[b.get("namespace"), len(b.get("ruleNames") or []), b.get("ruleNames")] for b in builtin],
    )
    doc.data.update({"sets": len(rows), "on": sum(1 for r in rows if r.get("enabled"))})
    return doc


@view(
    "capa-rules",
    "Settings, capa rules: the capability rules added here, with scope and whether on.",
    permission=("read", "rules.manage"),
)
async def capa_rules(ask, params: dict[str, Any]) -> Doc:
    rows = (await ask("/api/capa-rules")).get("rules") or []
    doc = Doc(title="capa rules", web_url="/settings/rules/capa")
    doc.h(f"capa rules added here ({len(rows)})", 1)
    doc.table(
        ["Name", "Namespace", "Scope", "On", "Added by", "Changed (UTC)"],
        [
            [
                r.get("name"),
                r.get("namespace"),
                r.get("scope"),
                bool(r.get("enabled")),
                r.get("createdBy"),
                when(r.get("updatedAt")),
            ]
            for r in rows
        ],
    )
    doc.data.update({"rules": len(rows), "on": sum(1 for r in rows if r.get("enabled"))})
    return doc


@view(
    "flirt-signatures",
    "Settings, FLIRT signatures: the library signatures uploaded for disassembly, in the order they apply.",
    permission=("read", "rules.manage"),
)
async def flirt_signatures(ask, params: dict[str, Any]) -> Doc:
    rows = (await ask("/api/flirt-signatures")).get("signatures") or []
    doc = Doc(title="FLIRT signatures", web_url="/settings/rules/flirt")
    doc.h(f"FLIRT signatures ({len(rows)})", 1)
    doc.table(
        ["Name", "File", "Kind", "Size (bytes)", "On", "Added by"],
        [
            [
                r.get("name"),
                r.get("fileName"),
                r.get("kind"),
                r.get("size"),
                bool(r.get("enabled")),
                r.get("createdBy"),
            ]
            for r in rows
        ],
    )
    doc.data["signatures"] = len(rows)
    return doc


@view(
    "script-signatures",
    "Settings, Script signatures: what URL analysis looks for in scripts, the worst first, with points.",
    permission=("read", "rules.manage"),
)
async def script_signatures(ask, params: dict[str, Any]) -> Doc:
    rows = (await ask("/api/script-signatures")).get("signatures") or []
    doc = Doc(title="Script signatures", web_url="/settings/rules/script-signatures")
    doc.h(f"Script signatures ({len(rows)})", 1)
    doc.table(
        ["Key", "Title", "Severity", "Points", "On", "Built in", "Changed here"],
        [
            [
                r.get("key"),
                r.get("title"),
                r.get("severity"),
                r.get("points"),
                bool(r.get("enabled")),
                bool(r.get("builtin")),
                bool(r.get("changed")),
            ]
            for r in rows
        ],
    )
    doc.data.update({"signatures": len(rows), "off": [r.get("key") for r in rows if not r.get("enabled")]})
    return doc


# --- audit -----------------------------------------------------------------------------


@view(
    "audit",
    "Settings, Audit log: who did what, newest first, with the state of its chain. Filter by actor, action, "
    "incident and time.",
    params=(
        Param("actor", "string", False, "Part of the name of who did it"),
        Param("action", "string", False, "The action: `playbook.run`, `playbook.*`"),
        Param("incident", "string", False, "The id of an incident"),
        Param("since", "string", False, "From this time (ISO 8601, or `now-7d`)"),
        Param("until", "string", False, "Up to this time"),
        Param("q", "string", False, "More of the query language, or plain words"),
        Param("limit", "integer", False, "How many entries (1 to 200)", 50),
        Param("offset", "integer", False, "How many to pass over", 0),
    ),
    permission=("audit.read",),
    large=True,
)
async def audit(ask, params: dict[str, Any]) -> Doc:
    limit, offset = _bounds(params)
    parts = [params["q"]] if params.get("q") else []
    for field, value in (("action:", "action"), ("at:>=", "since"), ("at:<=", "until")):
        if params.get(value):
            quoted = str(params[value]).replace("\\", "\\\\").replace('"', '\\"')
            # A star or a time back from now is read as such only without quotes.
            bare = re.fullmatch(r"[A-Za-z0-9_.*:+-]+", str(params[value]))
            parts.append(f"{field}{params[value]}" if bare else f'{field}"{quoted}"')
    found = await ask(
        "/api/audit",
        limit=limit,
        offset=offset,
        q=" ".join(parts) or None,
        actor=params.get("actor"),
        incidentId=params.get("incident"),
    )
    chain = await ask("/api/audit/chain")
    rows = found.get("entries") or []
    doc = Doc(title="Audit log", web_url="/settings/system/audit-log")
    await _incidents_of(ask, doc, [r.get("incidentId") for r in rows])
    doc.h("Audit log", 1)
    doc.h("Chain")
    verified, problem = chain.get("verified") or {}, chain.get("problem") or {}
    doc.kv(
        [
            ("Entries", chain.get("entries")),
            ("Verified up to entry", verified.get("seq")),
            ("Verified at (UTC)", verified.get("at")),
            ("Problem", problem.get("text") or "none found"),
        ]
    )
    doc.h(f"Entries ({len(rows)} of {found.get('total')} from {offset + 1})")
    long: list[tuple[int, str]] = []
    table = []
    for n, r in enumerate(rows, offset + 1):
        details = str(_scrub(r.get("details") or ""))
        if "\n" in details or len(details) > 200:
            long.append((n, details))
            details = f"(below, entry {n})"
        table.append(
            [
                n,
                when(r.get("at")),
                r.get("actor") or "system",
                r.get("action"),
                details,
                r.get("incidentName"),
                r.get("incidentId"),
                r.get("origin"),
            ]
        )
    doc.table(["#", "At (UTC)", "Actor", "Action", "Details", "Incident", "Incident id", "Origin"], table, limit=limit)
    for n, details in long:
        doc.line(f"Details of entry {n}:").untrusted(details, "audit details", limit=1_500)
    doc.data.update(
        {
            "total": found.get("total"),
            "entries": [{k: r.get(k) for k in ("id", "at", "actor", "action", "incidentId")} for r in rows],
            "chainProblem": problem.get("text"),
        }
    )
    for incident_id in list(dict.fromkeys(r.get("incidentId") for r in rows if r.get("incidentId")))[:30]:
        doc.link("incident", "incident.summary", incident_id)
    return doc


# --- lists -----------------------------------------------------------------------------


@view(
    "lists",
    "Settings, Lists: every named list with its description, how many items it holds and where it is used.",
)
async def lists(ask, params: dict[str, Any]) -> Doc:
    found = await ask("/api/lists")
    rows = found.get("lists") or []
    doc = Doc(title="Lists", web_url="/settings/lists/all")
    doc.h(f"Lists ({len(rows)})", 1)
    doc.table(
        ["Name", "Label", "Kind", "Items", "Items are", "Built in", "Playbooks write", "Used by", "Description"],
        [
            [
                r.get("name"),
                r.get("label"),
                r.get("kind"),
                r.get("items"),
                r.get("itemType"),
                bool(r.get("builtin")),
                bool(r.get("writableByAutomation")),
                r.get("usedBy"),
                r.get("description"),
            ]
            for r in rows
        ],
    )
    pointers = found.get("pointers") or {}
    doc.h("Which list each feature reads")
    doc.table(["Feature setting", "List"], [[k, v.get("list")] for k, v in sorted(pointers.items())])
    doc.data["lists"] = [{"name": r.get("name"), "items": r.get("items")} for r in rows]
    for r in rows[:50]:
        doc.link("item", "list", r.get("name"), r.get("label"))
    return doc


@view(
    "list",
    "One named list with its items. The id is the list's name.",
    of="list",
    params=(
        Param("limit", "integer", False, "How many items (1 to 500)", 100),
        Param("offset", "integer", False, "How many to pass over", 0),
    ),
    large=True,
)
async def one_list(ask, name: str, params: dict[str, Any]) -> Doc:
    limit, offset = _bounds(params, 100, 500)
    found = await ask(f"/api/lists/{ask.seg(name)}")
    doc = Doc(
        title=f"List: {found.get('label')}",
        web_url=f"/settings/lists/all?open={ask.seg(name)}",
        updated_at=found.get("updatedAt") or None,
    )
    doc.h(f"List: {found.get('label')}", 1)
    doc.kv(
        [
            ("Name", found.get("name")),
            ("Description", found.get("description")),
            ("Kind", found.get("kind")),
            ("Items are", found.get("itemType")),
            ("Items", found.get("items")),
            ("TLP", found.get("tlp")),
            ("Watched", found.get("watched")),
            ("Used by", found.get("usedBy")),
            ("Changed (UTC)", found.get("updatedAt")),
        ]
    )
    if found.get("kind") == "json":
        doc.h("Document").untrusted(_scrub(found.get("document")), "list document")
        return doc
    entries = found.get("entries") or []
    shown = entries[offset : offset + limit]
    doc.h(f"Items ({len(entries)})")

    def key(entry: dict) -> str:
        value = entry.get("key", entry.get("value"))
        return address(value, params) if found.get("kind") == "indicators" else str(value)

    doc.table(
        ["Item", "Value", "Note", "Added (UTC)", "By", "Expires (UTC)"],
        [
            [
                key(e),
                _scrub(e.get("value")) if "key" in e else None,
                e.get("note"),
                when(e.get("addedAt")),
                e.get("addedBy"),
                e.get("expiresAt"),
            ]
            for e in shown
        ],
        limit=limit,
        total=len(entries),
    )
    doc.data.update({"name": found.get("name"), "items": len(entries)})
    doc.link("list", "lists", title="All lists")
    return doc


# --- settings of incidents -------------------------------------------------------------


@view(
    "incident-types",
    "Settings, Types: the incident types with their fields, close reasons, default playbook and SLA.",
    large=True,
)
async def incident_types(ask, params: dict[str, Any]) -> Doc:
    rows = (await ask("/api/incident-types")).get("types") or []
    doc = Doc(title="Incident types", web_url="/settings/incidents/types")
    doc.h(f"Incident types ({len(rows)})", 1)
    for t in rows:
        doc.h(f"{t.get('name')} ({t.get('id')})")
        doc.kv(
            [
                ("Description", t.get("description")),
                ("Built in", bool(t.get("builtin"))),
                ("Incidents of this type", t.get("incidents")),
                (
                    "Fields (* required, ** required to close)",
                    [
                        f"{f.get('name')}{'*' if f.get('required') else ''}{'**' if f.get('requiredOnClose') else ''}"
                        for f in t.get("fields") or []
                    ],
                ),
                (
                    "Close reasons",
                    [r.get("label", r) if isinstance(r, dict) else r for r in t.get("closeReasons") or []],
                ),
                ("Default playbook", t.get("defaultPlaybookId")),
                ("Run by itself", bool(t.get("autoRun"))),
                ("Seen by roles", t.get("visibleToRoles")),
            ]
        )
        if t.get("defaultPlaybookId"):
            doc.link("related", "playbook", t["defaultPlaybookId"], f"Default playbook of {t.get('name')}")
    doc.data["types"] = [{"id": t.get("id"), "name": t.get("name")} for t in rows]
    return doc


@view(
    "sla",
    "Settings, SLA: the timers of each incident type, in minutes by severity, and whether business hours count.",
)
async def sla(ask, params: dict[str, Any]) -> Doc:
    rows = (await ask("/api/incident-types")).get("types") or []
    doc = Doc(title="SLA", web_url="/settings/incidents/sla")
    doc.h("SLA timers", 1)
    out = []
    for t in rows:
        for rule in t.get("sla") or []:
            out.append(
                [
                    t.get("name"),
                    rule.get("field"),
                    rule.get("minutes"),
                    ", ".join(f"{k}: {v}" for k, v in sorted((rule.get("bySeverity") or {}).items())),
                    bool(rule.get("businessHours")),
                ]
            )
    doc.table(["Incident type", "Timer", "Minutes", "Minutes by severity", "Business hours only"], out)
    doc.data["timers"] = len(out)
    doc.link("related", "business-hours", title="Business hours")
    return doc


@view(
    "fields",
    "Settings, All fields: the registry of the fields of incidents, with type, label and choices.",
    large=True,
)
async def fields(ask, params: dict[str, Any]) -> Doc:
    rows = (await ask("/api/fields")).get("fields") or []
    doc = Doc(title="Fields", web_url="/settings/incidents/all-fields")
    doc.h(f"Fields ({len(rows)})", 1)

    def choices(options: Any) -> Any:
        found = (options or {}).get("choices") or (options or {}).get("columns") or []
        return [c.get("value") or c.get("name") if isinstance(c, dict) else c for c in found]

    doc.table(
        ["Name", "Label", "Type", "Applies to", "System", "Choices", "Description"],
        [
            [
                r.get("name"),
                r.get("label"),
                r.get("type"),
                r.get("appliesTo"),
                bool(r.get("system")),
                choices(r.get("options")),
                r.get("description"),
            ]
            for r in rows
        ],
    )
    doc.data["fields"] = [r.get("name") for r in rows]
    return doc


@view(
    "preprocess-rules",
    "Settings, Pre-processing rules: what is done to a fetched alert before it becomes an incident.",
    permission=("incidents.configure",),
)
async def preprocess_rules(ask, params: dict[str, Any]) -> Doc:
    rows = (await ask("/api/preprocess-rules")).get("rules") or []
    doc = Doc(title="Pre-processing rules", web_url="/settings/incidents/pre-processing")
    doc.h(f"Pre-processing rules ({len(rows)}), in the order they are tried", 1)
    doc.table(
        ["#", "Name", "On", "When", "Action", "Parameters"],
        [
            [
                r.get("position"),
                r.get("name"),
                bool(r.get("enabled")),
                _scrub(r.get("when")),
                r.get("action"),
                _scrub(r.get("params")),
            ]
            for r in rows
        ],
    )
    doc.data["rules"] = [{"id": r.get("id"), "action": r.get("action"), "enabled": r.get("enabled")} for r in rows]
    return doc


@view(
    "archive-settings",
    "Settings, Archiving: whether closed incidents are archived by themselves, and after how many days.",
    permission=("admin", "incidents.archive"),
)
async def archive_settings(ask, params: dict[str, Any]) -> Doc:
    found = await ask("/api/settings/archive")
    doc = Doc(title="Archiving", web_url="/settings/incidents/archiving")
    doc.h("Archiving", 1)
    doc.kv([("Closed incidents are archived by themselves", bool(found.get("enabled"))), ("Days", found.get("days"))])
    doc.data.update({"enabled": found.get("enabled"), "days": found.get("days")})
    return doc


# --- automation settings and content ---------------------------------------------------


@view(
    "packs",
    "Settings, Content packs: the installed packs, their versions and what each holds.",
    permission=("content.manage",),
    large=True,
)
async def packs(ask, params: dict[str, Any]) -> Doc:
    rows = (await ask("/api/packs")).get("packs") or []
    doc = Doc(title="Content packs", web_url="/settings/automation/content-packs")
    doc.h(f"Installed content packs ({len(rows)})", 1)
    doc.table(
        ["Name", "Version", "Vendor", "Built in", "Items", "Missing", "Changed here", "Installed (UTC)", "Id"],
        [
            [
                p.get("name"),
                p.get("version"),
                p.get("vendor"),
                bool(p.get("builtin")),
                len(p.get("items") or []),
                sum(1 for i in p.get("items") or [] if not i.get("there")),
                sum(1 for i in p.get("items") or [] if i.get("changed")),
                when(p.get("installedAt")),
                p.get("id"),
            ]
            for p in rows
        ],
    )
    for p in rows:
        kinds: dict[str, list[str]] = {}
        for item in p.get("items") or []:
            kinds.setdefault(str(item.get("label")), []).append(str(item.get("name")))
        doc.h(f"{p.get('name')}: contents", 3)
        doc.kv([("Description", p.get("description"))])
        for label in sorted(kinds):
            names = kinds[label]
            more = f" and {len(names) - 30} more" if len(names) > 30 else ""
            doc.line(f"- {cell(label, 60)} ({len(names)}): {cell(names[:30], 1_000)}{more}")
    doc.data["packs"] = [{"id": p.get("id"), "version": p.get("version")} for p in rows]
    return doc


@view(
    "automation-network",
    "Settings, Network and data: the hosts every playbook may reach, the classes of data and whether an e-mail "
    "server is set.",
    permission=("admin",),
)
async def automation_network(ask, params: dict[str, Any]) -> Doc:
    found = await ask("/api/automation/settings")
    classes = await ask("/api/automation/data-classes")
    hosts = found.get("hosts") or []
    doc = Doc(title="Network and data", web_url="/settings/automation/network-and-data")
    doc.h("Network and data", 1)
    doc.kv(
        [
            ("Hosts listed for every playbook", hosts or "none"),
            ("An e-mail server is set", bool((found.get("smtp") or {}).get("host"))),
            ("Classes of data that always leave", classes.get("always")),
        ]
    )
    doc.h("Classes of data an admin can open to a playbook")
    doc.table(
        ["Id", "Label", "Warning"],
        [[c.get("id"), c.get("label"), c.get("warning")] for c in classes.get("classes") or []],
    )
    doc.data["hosts"] = hosts
    return doc


@view(
    "automation-switch",
    "Settings, Stop all: whether automation is on and whether its worker answers.",
    permission=("automation.run",),
)
async def automation_switch(ask, params: dict[str, Any]) -> Doc:
    found = await ask("/api/automation/state")
    doc = Doc(title="Automation switch", web_url="/settings/automation/stop-all")
    doc.h("Automation switch", 1)
    doc.kv([("Automation is on", bool(found.get("enabled"))), ("Its worker answers", bool(found.get("workerAlive")))])
    doc.data.update({"enabled": found.get("enabled"), "workerAlive": found.get("workerAlive")})
    return doc


# --- analysis, indicators, bulk --------------------------------------------------------


@view(
    "business-hours",
    "Settings, Business hours: the working days, hours and time zone that off-hours and SLA timers go by.",
)
async def business_hours(ask, params: dict[str, Any]) -> Doc:
    hours = (await ask("/api/settings")).get("businessHours") or {}
    doc = Doc(title="Business hours", web_url="/settings/analysis/business-hours")
    doc.h("Business hours", 1)
    doc.kv([(name, hours[name]) for name in sorted(hours)])
    doc.data["businessHours"] = hours
    return doc


@view(
    "mail-settings",
    "Settings, Mail analysis: the organisation's own domains and the mail servers it trusts.",
)
async def mail_settings(ask, params: dict[str, Any]) -> Doc:
    mail = (await ask("/api/settings")).get("mail") or {}
    doc = Doc(title="Mail analysis settings", web_url="/settings/analysis/mail-analysis")
    doc.h("Mail analysis settings", 1)
    for title, key in (("Own domains", "orgDomains"), ("Trusted authentication servers", "trustedAuthServers")):
        values = mail.get(key) or []
        doc.h(f"{title} ({len(values)})")
        doc.table(["Name"], [[address(v, params)] for v in values])
        doc.data[key] = values
    return doc


@view(
    "report-header",
    "Settings, Report header: the organisation name printed on incident reports and whether a logo is set.",
)
async def report_header(ask, params: dict[str, Any]) -> Doc:
    report = (await ask("/api/settings")).get("report") or {}
    doc = Doc(title="Report header", web_url="/settings/analysis/report-header")
    doc.h("Report header", 1)
    name = report.get("orgName")
    doc.kv([("Organisation", name or "not set"), ("A logo is set", bool(report.get("logo")))])
    doc.data["organisation"] = name or None
    return doc


@view(
    "allowlist",
    "Settings, IOC allowlist: the addresses, networks and domains that are never taken for indicators.",
    large=True,
)
async def allowlist(ask, params: dict[str, Any]) -> Doc:
    found = (await ask("/api/settings")).get("iocAllowlist") or []
    doc = Doc(title="IOC allowlist", web_url="/settings/indicators/allowlist")
    doc.h(f"IOC allowlist ({len(found)})", 1)
    doc.table(["Entry"], [[address(v, params)] for v in found], limit=500)
    doc.data["entries"] = len(found)
    doc.link("related", "lists", title="Lists")
    return doc


@view(
    "enrichment-sources",
    "Settings, Threat intelligence: the sources that judge indicators, whether each is on, and the automatic "
    "look-up and retention settings. No keys.",
)
async def enrichment_sources(ask, params: dict[str, Any]) -> Doc:
    found = await ask("/api/enrichment/sources")
    rows = found.get("sources") or []
    settings = found.get("settings") or {}
    doc = Doc(title="Threat intelligence", web_url="/settings/indicators/threat-intelligence")
    doc.h(f"Sources ({len(rows)})", 1)
    doc.table(
        ["Source", "Id", "Judges", "On", "Instance", "Weight", "Informational", "Per minute", "Per day", "Cache (h)"],
        [
            [
                s.get("label"),
                s.get("id"),
                s.get("types"),
                bool(s.get("on")),
                s.get("instance"),
                s.get("weight"),
                bool(s.get("informational")),
                (s.get("limits") or {}).get("perMinute"),
                (s.get("limits") or {}).get("perDay"),
                (s.get("limits") or {}).get("cacheHours"),
            ]
            for s in rows
        ],
    )
    doc.h("Automatic look-ups")
    doc.kv([(f"Automatic: {k}", bool(v)) for k, v in sorted((settings.get("auto") or {}).items())])
    doc.kv([(f"Days an answer stands: {k}", v) for k, v in sorted((settings.get("retentionDays") or {}).items())])
    doc.kv([("Expired answers are asked again", bool(settings.get("refreshExpired")))])
    guard = found.get("guard") or []
    doc.h("What the look-ups may send")
    doc.table(["Class", "Open"], [[g.get("label"), bool(g.get("open"))] for g in guard])
    doc.data.update({"on": [s.get("id") for s in rows if s.get("on")], "auto": settings.get("auto")})
    return doc


@view(
    "found-settings",
    "Settings, Indicators found: whether incidents are read for indicators as they come in, and by which rules.",
)
async def found_settings(ask, params: dict[str, Any]) -> Doc:
    found = await ask("/api/iocs/found/settings")
    doc = Doc(title="Indicators found", web_url="/settings/indicators/found")
    doc.h("Indicators found", 1)
    doc.kv(
        [
            ("Incidents are read for indicators", bool(found.get("enabled"))),
            ("Types taken", found.get("types")),
            ("Private addresses left out", bool(found.get("leaveOutPrivate"))),
            ("Benign ones left out", bool(found.get("leaveOutBenign"))),
            ("Most for one incident", found.get("cap")),
            ("Paths left out", found.get("skip")),
            ("Looked up automatically", found.get("lookUps")),
            (
                "Instances told apart",
                ", ".join(
                    f"{k}: {'read' if v else 'not read'}" for k, v in sorted((found.get("instances") or {}).items())
                ),
            ),
        ]
    )
    doc.data.update({"enabled": found.get("enabled"), "cap": found.get("cap")})
    return doc


@view(
    "bulk-jobs",
    "Settings, Bulk actions: the caller's bulk jobs (what each did, refused or failed) and the limits.",
    params=(
        Param("everybody", "boolean", False, "Every account's jobs (admin or audit reader)", False),
        Param("limit", "integer", False, "How many jobs (1 to 100)", 30),
    ),
)
async def bulk_jobs(ask, params: dict[str, Any]) -> Doc:
    limit, _ = _bounds(params, 30, 100)
    found = await ask("/api/bulk", limit=limit, everybody=bool(params.get("everybody")))
    jobs = found.get("jobs") or []
    limits = found.get("limits") or {}
    doc = Doc(title="Bulk actions", web_url="/settings/system/bulk")
    # A job on incidents says their names: of the strictest of all of them.
    if jobs:
        await _all_incidents_tlp(ask, doc)
    doc.h(f"Bulk jobs ({len(jobs)})", 1)
    doc.table(
        ["What", "List", "Action", "By", "State", "Items", "Done", "Skipped", "Refused", "Failed", "Created (UTC)"],
        [
            [
                j.get("label"),
                j.get("list"),
                j.get("action"),
                j.get("actor"),
                j.get("state"),
                j.get("total"),
                j.get("done"),
                j.get("skipped"),
                j.get("refused"),
                j.get("failed"),
                when(j.get("createdAt")),
            ]
            for j in jobs
        ],
    )
    doc.h("Limits")
    doc.kv([(name, limits[name]) for name in sorted(limits)])
    doc.data["jobs"] = [{k: j.get(k) for k in ("id", "state", "total", "failed")} for j in jobs]
    return doc
