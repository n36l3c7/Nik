"""The working side of an incident (War Room, work plan, context, indicators, timeline, automation, mirror,
linked incidents, the pages of its type, its report) and the "My tasks" page."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from .. import Doc, Param, ViewError, cell, view
from .common import INCIDENT_VIEWS, address, incident_head, number, when

# The screens of the web app these views show (see ``screens.py``).
SCREENS: dict[str, tuple[str, ...] | str] = {
    "tab:warroom": ("incident.war-room",),
    "tab:workplan": ("incident.work-plan",),
    "tab:context": ("incident.context", "incident.linked", "incident.pages", "incident.report"),
    "tab:iocs": ("incident.indicators",),
    "tab:timeline": ("incident.timeline",),
    "tab:automation": ("incident.automation", "incident.mirror"),
    "rail:tasks": ("tasks", "task"),
}

INCIDENT_VIEWS.extend(
    [
        ("war-room", "War Room"),
        ("work-plan", "Work plan"),
        ("context", "Context"),
        ("indicators", "Indicators"),
        ("timeline", "Timeline"),
        ("automation", "Automation"),
        ("mirror", "Mirror"),
        ("linked", "Linked incidents"),
        ("pages", "Pages of its type"),
        ("report", "Report"),
    ]
)

# More incidents than this behind a list of tasks and their TLP is not asked one by one: the view is RED.
_TLP_ASKS = 30


def _clamp(value: Any, low: int, high: int, default: int) -> int:
    return max(low, min(high, default if value is None else value))


def _at(value: Any) -> str:
    """A time given in milliseconds since 1970, as ISO 8601 in UTC."""
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return when(value)
    try:
        return datetime.fromtimestamp(value / 1000, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return cell(value, 40)


def _ms(value: Any) -> int | None:
    """A moment a caller gave (milliseconds, or ISO 8601; UTC when it names no zone) as milliseconds."""
    text = str(value or "").strip()
    if not text:
        return None
    if text.isdigit() and len(text) <= 14:
        return int(text)
    try:
        moment = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        raise ViewError(422, "A time is ISO 8601 (2026-01-31T08:00:00Z) or milliseconds since 1970") from None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return int(moment.timestamp() * 1000)


def _long(value: Any) -> bool:
    return (
        isinstance(value, (dict, list))
        and len(cell(value, 10_000)) > 200
        or isinstance(value, str)
        and (len(value) > 200 or "\n" in value)
    )


def _pairs(doc: Doc, pairs: list[tuple[str, Any]], source: str) -> None:
    """Facts whose values come from outside: short ones on their line, long ones each in a block."""
    for name, value in pairs:
        if value in (None, "", [], {}):
            continue
        if _long(value):
            doc.line(f"- **{cell(name, 80)}:**").untrusted(value, source)
        else:
            doc.line(f"- **{cell(name, 80)}:** {cell(value, 500)}")
    doc.line()


# --------------------------------------------------------------------------- #
# War Room                                                                    #
# --------------------------------------------------------------------------- #
def _entry(doc: Doc, entry: dict[str, Any], step: dict[str, Any] | None) -> None:
    body = entry.get("body") or {}
    kind = entry.get("kind")
    head = [when(entry.get("at")), cell(entry.get("author") or "nik", 80), cell(kind, 20)]
    if entry.get("tags"):
        head.append("tags: " + cell(entry["tags"]))
    head.append(f"entry {cell(entry.get('id'), 80)}")
    if entry.get("parentId"):
        head.append(f"answers entry {cell(entry['parentId'], 80)}")
    if entry.get("runId"):
        head.append(f"run {cell(entry['runId'], 80)}")
    doc.line("**" + head[0] + "** · " + " · ".join(head[1:]))
    if kind == "note":
        said = [
            name
            for name, on in (("written by automation", body.get("automation")), ("edited", body.get("edited")))
            if on
        ]
        if said:
            doc.line(f"({', '.join(said)})")
        doc.untrusted(body.get("text") or "", "note")
    elif kind == "mirror":
        _pairs(
            doc,
            [
                ("Direction", body.get("direction")),
                ("Connection", body.get("connection")),
                ("Written there by", body.get("from")),
                ("Written there at", body.get("at")),
            ],
            "mirror",
        )
        doc.untrusted(body.get("text") or "", "mirrored comment")
    elif kind == "command":
        doc.kv([("Status", body.get("status")), ("Script button pressed", body.get("button"))])
        doc.untrusted(body.get("line") or "", "command line")
        if body.get("error"):
            doc.untrusted(body["error"], "command error")
    elif kind in ("result", "error"):
        _pairs(
            doc,
            [
                ("Step", body.get("title") or body.get("what")),
                ("Action", body.get("what")),
                ("Playbook", None if body.get("adhoc") else body.get("playbook")),
            ],
            "step",
        )
        if kind == "error":
            doc.untrusted(body.get("error") or "It failed", "step error")
    elif kind == "approval":
        _pairs(
            doc,
            [
                ("Question", body.get("question")),
                ("Answer", body.get("answer")),
                ("Comment", body.get("comment")),
                ("Playbook", body.get("playbook")),
            ],
            "approval",
        )
    elif kind == "task":
        _pairs(
            doc,
            [
                ("Task", body.get("title")),
                ("State", body.get("state") or "done"),
                ("For", body.get("for")),
                ("Answer", body.get("answer")),
                ("Comment", body.get("comment")),
            ],
            "task",
        )
    else:
        doc.untrusted(body.get("text") or body.get("title") or "", f"{kind} line")
        if body.get("item") not in (None, "", {}, []):
            doc.untrusted(body["item"], "item as it came")
    if step:
        doc.line(f"Step status: {cell(step.get('status'), 30)}" + (" (dry run)" if step.get("dryRun") else ""))
        for label, key in (("Result", "output"), ("What was sent", "request"), ("What it was given", "input")):
            if step.get(key) not in (None, "", {}, []):
                doc.line(f"{label}:").untrusted(step[key], f"step {key}", limit=3_000)
        if step.get("error") and kind != "error":
            doc.line("Error:").untrusted(step["error"], "step error", limit=2_000)
        if step.get("log"):
            doc.line("Log:").untrusted(step["log"], "step log", limit=1_500)
    doc.line()


@view(
    "incident.war-room",
    "The War Room of an incident (id: the incident's uuid): notes, commands and their results, what playbooks did, "
    "tasks, approvals, mirrored comments and system lines, oldest first, with author, time, kind and tags.",
    of="incident",
    params=(
        Param("show", "string", False, "`all`, `notes`, `commands`, `automation` or `evidence`", "all"),
        Param("tag", "string", False, "Only entries with this tag"),
        Param("author", "string", False, "Only entries of this author"),
        Param("limit", "integer", False, "How many of the latest entries (1 to 500)", 100),
        Param("before", "string", False, "Only entries older than this time (the `at` of an entry), to page back"),
        Param("results", "integer", False, "For how many of the latest steps what they gave is written (0 to 30)", 10),
    ),
    large=True,
)
async def war_room(ask, incident_id: str, params: dict[str, Any]) -> Doc:
    doc, incident = await incident_head(ask, incident_id, "War Room", "war_room")
    limit = _clamp(params["limit"], 1, 500, 100)
    show = params["show"] or "all"
    base = f"/api/incidents/{ask.seg(incident_id)}/war-room"
    entries = (
        await ask(
            base,
            show=show,
            tag=params["tag"],
            author=params["author"],
            limit=limit,
            before=params["before"],
        )
    )["entries"]
    wanted = _clamp(params["results"], 0, 30, 10)
    with_step = [e for e in entries if e.get("stepId") and e.get("kind") in ("result", "error")]
    steps: dict[str, Any] = {}
    for entry in with_step[-wanted:] if wanted else []:
        found = await ask.maybe(f"{base}/{ask.seg(entry['id'])}")
        steps[entry["id"]] = (found or {}).get("step")
    doc.kv([("Shown", show), ("Tag", params["tag"]), ("Author", params["author"]), ("Before", params["before"])])
    doc.h(f"Entries ({len(entries)})")
    if len(entries) >= limit:
        doc.p(f"The latest {limit} are shown; give before={cell(entries[0].get('at'), 40)} for older ones.")
    if len(with_step) > wanted:
        doc.p(f"What a step gave is written for the latest {wanted} of {len(with_step)} steps (parameter results).")
    if not entries:
        doc.p("None.")
    else:
        doc.p("Times are UTC.")
    for entry in entries:
        _entry(doc, entry, steps.get(entry["id"]))
    doc.data.update({"entries": len(entries), "oldest": entries[0]["at"] if entries else None})
    runs: list[str] = []
    for entry in reversed(entries):
        if entry.get("runId") and entry["runId"] not in runs:
            runs.append(entry["runId"])
    for run_id in runs[:30]:
        doc.link("run", "playbook-run", run_id)
    return doc


# --------------------------------------------------------------------------- #
# Work plan                                                                   #
# --------------------------------------------------------------------------- #
def _answer(task: dict[str, Any]) -> Any:
    return task.get("answer") if task.get("answer") not in (None, "", {}) else None


def _due(task: dict[str, Any] | None) -> str:
    return when((task or {}).get("dueAt"))


@view(
    "incident.work-plan",
    "The work plan of an incident (id: the incident's uuid): for each playbook run its steps by phase with their "
    "state, assignee, due time and results, and the tasks added by hand.",
    of="incident",
    large=True,
)
async def work_plan(ask, incident_id: str, params: dict[str, Any]) -> Doc:
    doc, incident = await incident_head(ask, incident_id, "Work plan", "work_plan")
    plan = await ask(f"/api/incidents/{ask.seg(incident_id)}/work-plan")
    counts = plan.get("counts") or {}
    doc.kv([("Tasks", counts.get("tasks")), ("Open", counts.get("open")), ("Done", counts.get("done"))], empty=True)
    doc.p("Times are UTC.")
    answered: list[dict[str, Any]] = []
    every: list[dict[str, Any]] = []
    plans = plan.get("plans") or []
    doc.h(f"Plans of playbook runs ({len(plans)})")
    if not plans:
        doc.p("None.")
    for run in plans:
        steps = [step for phase in run.get("phases") or [] for step in phase.get("steps") or []]
        done = sum(1 for step in steps if step.get("status") in ("done", "skipped"))
        doc.h(f"Playbook {run.get('playbook') or '(deleted)'}", 3)
        doc.kv(
            [
                ("Run", run.get("runId")),
                ("Status", run.get("status")),
                ("Started", run.get("startedAt")),
                ("Finished", run.get("finishedAt")),
                ("Steps done", f"{done} of {len(steps)}"),
            ]
        )
        rows = []
        for phase in run.get("phases") or []:
            for step in phase.get("steps") or []:
                task = step.get("task")
                rows.append(
                    [
                        phase.get("name"),
                        (task or {}).get("title") or step.get("name"),
                        step.get("kind"),
                        step.get("status"),
                        step.get("port"),
                        (task or {}).get("for") or step.get("summary"),
                        _due(task),
                        when(step.get("finishedAt")),
                        step.get("error"),
                        (task or {}).get("id"),
                    ]
                )
                if task:
                    every.append(task)
        doc.table(
            ["Phase", "Step", "Kind", "State", "Way taken", "For", "Due", "Finished", "Error", "Task id"],
            rows,
            limit=100,
        )
        doc.link("run", "playbook-run", run.get("runId"), run.get("playbook"))
        if run.get("playbookId"):
            doc.link("playbook", "playbook", run.get("playbookId"), run.get("playbook"))
    hand = plan.get("tasks") or []
    every += hand
    doc.h(f"Tasks added by hand ({len(hand)})")
    doc.table(
        ["Title", "State", "For", "Due", "Created by", "Completed by", "Completed", "Task id"],
        [
            [
                t.get("title"),
                t.get("status"),
                t.get("for"),
                _due(t),
                t.get("createdBy"),
                t.get("completedBy"),
                when(t.get("completedAt")),
                t.get("id"),
            ]
            for t in hand
        ],
        limit=100,
    )
    answered = [t for t in every if _answer(t) or t.get("instructions")]
    doc.h(f"Instructions and answers of tasks ({len(answered)})")
    if not answered:
        doc.p("None.")
    for task in answered[:60]:
        doc.line(f"**{cell(task.get('title'), 200)}** (task {cell(task.get('id'), 60)})")
        if task.get("instructions"):
            doc.line("Instructions:").untrusted(task["instructions"], "task instructions", limit=2_000)
        if _answer(task):
            doc.line("Answer:").untrusted(task["answer"], "task answer", limit=2_000)
        doc.line()
    if len(answered) > 60:
        doc.p(f"60 of {len(answered)} shown.")
    for task in every[:50]:
        doc.link("item", "task", task.get("id"), task.get("title"))
    doc.data.update({"tasks": counts.get("tasks"), "open": counts.get("open"), "runs": [p.get("runId") for p in plans]})
    return doc


# --------------------------------------------------------------------------- #
# Context                                                                     #
# --------------------------------------------------------------------------- #
def _source(found: dict[str, Any] | None) -> str:
    if not found:
        return "—"
    source = str(found.get("source") or "")
    if source == "nik":
        said = "Nik's analysis"
    elif source.startswith("connector:"):
        said = f"connector {source[10:]}"
    elif source.startswith("user:"):
        said = source[5:]
    elif source.startswith("run:"):
        said = f"playbook run {source[4:]}"
    else:
        said = source or "unknown"
    return f"{cell(said, 120)} at {when(found.get('at'))}"


def _item_key(schema: dict[str, Any], entity: str, item: Any) -> str | None:
    keys = (schema.get(entity) or {}).get("key") or []
    if not keys or not isinstance(item, dict):
        return None
    parts = [item.get(key) for key in keys]
    if any(part in (None, "") for part in parts):
        return None
    return f"{entity}:{'+'.join(str(part) for part in parts)}"


@view(
    "incident.context",
    "The context of an incident (id: the incident's uuid): the fields, entities and connector values playbooks read "
    "and write, with who set each item.",
    of="incident",
    params=(
        Param("entity", "string", False, "Only this entity of the context (File, Mail, IP, …, or ext)"),
        Param("limit", "integer", False, "How many items of each entity (1 to 200)", 30),
        Param("offset", "integer", False, "How many items of each entity to pass over", 0),
    ),
    permission=("automation.run",),
    large=True,
)
async def context(ask, incident_id: str, params: dict[str, Any]) -> Doc:
    doc, incident = await incident_head(ask, incident_id, "Context", "context")
    found = await ask(f"/api/incidents/{ask.seg(incident_id)}/context")
    limit = _clamp(params["limit"], 1, 200, 30)
    offset = max(0, params["offset"] or 0)
    only = params["entity"]
    held = found.get("context") or {}
    schema = found.get("schema") or {}
    provenance = found.get("provenance") or {}
    doc.p("Times are UTC.")
    if not only:
        fields = found.get("incident") or {}
        doc.h(f"incident: the fields ({len(fields)})")
        if not fields:
            doc.p("None.")
        else:
            _pairs(doc, sorted(fields.items()), "incident field")
    entities = sorted(name for name in held if name != "ext" and (not only or name == only))
    doc.h(f"context: entities ({len(entities)})")
    if not entities:
        doc.p("None.")
    counts: dict[str, int] = {}
    for name in entities:
        items = held[name] if isinstance(held[name], list) else [held[name]]
        counts[name] = len(items)
        doc.h(f"{name} ({len(items)})", 3)
        shown = items[offset : offset + limit]
        for index, item in enumerate(shown, start=offset):
            key = _item_key(schema, name, item)
            doc.line(f"**{cell(name, 40)}[{index}]**, set by {_source(provenance.get(key) if key else None)}")
            if isinstance(item, dict):
                _pairs(doc, list(item.items()), f"context {name}")
            else:
                doc.untrusted(item, f"context {name}").line()
        if len(items) > len(shown):
            doc.p(f"{len(shown)} of {len(items)} shown, from {offset + 1}.")
    ext = held.get("ext") or {}
    if not only or only == "ext":
        doc.h(f"context.ext: what connectors know beyond the entities ({len(ext)})")
        if not ext:
            doc.p("None.")
        for connector in sorted(ext):
            values = ext[connector] if isinstance(ext[connector], dict) else {"value": ext[connector]}
            doc.h(f"ext.{connector}", 3)
            for name, value in sorted(values.items()):
                doc.line(
                    f"`ext.{cell(connector, 40)}.{cell(name, 80)}`, set by "
                    f"{_source(provenance.get(f'ext.{connector}.{name}'))}"
                )
                doc.untrusted(value, f"connector {connector}", limit=3_000)
            doc.line()
    doc.data.update({"version": found.get("version"), "updatedAt": found.get("updatedAt"), "items": counts})
    return doc


# --------------------------------------------------------------------------- #
# Indicators                                                                  #
# --------------------------------------------------------------------------- #
@view(
    "incident.indicators",
    "The indicators of an incident (id: the incident's uuid): type, value, reputation verdict, where each was seen, "
    "how often, in how many other incidents, and those Nik found by itself or a person removed.",
    of="incident",
    params=(
        Param("type", "string", False, "Only one type: ip, domain, url, email, md5, sha1 or sha256"),
        Param("shared", "boolean", False, "Only those seen in other incidents too", False),
        Param("allowlisted", "boolean", False, "Show the allowlisted values too", False),
        Param("limit", "integer", False, "How many indicators (1 to 500)", 100),
        Param("offset", "integer", False, "How many to pass over", 0),
    ),
    large=True,
)
async def indicators(ask, incident_id: str, params: dict[str, Any]) -> Doc:
    doc, incident = await incident_head(ask, incident_id, "Indicators", "iocs")
    base = f"/api/incidents/{ask.seg(incident_id)}/iocs"
    every = (await ask(base)).get("iocs") or []
    found = await ask.maybe(f"{base}/found") or {}
    limit = _clamp(params["limit"], 1, 500, 100)
    offset = max(0, params["offset"] or 0)
    kept = [i for i in every if not i.get("allowlisted")]
    doc.kv(
        [
            ("Indicators (allowlisted left out)", len(kept)),
            ("Seen in other incidents", sum(1 for i in kept if i.get("otherIncidents"))),
            ("Network (IP, domain, URL)", sum(1 for i in kept if i.get("type") in ("ip", "domain", "url"))),
            ("Allowlisted", len(every) - len(kept)),
        ],
        empty=True,
    )
    rank = {"malicious": 0, "suspicious": 1, "unknown": 2, "harmless": 3}

    def order(item: dict) -> tuple:
        reputation = item.get("reputation") or {}
        return (
            rank.get(reputation.get("verdict"), 4),
            -(reputation.get("score") or 0),
            str(item.get("type")),
            str(item.get("value")),
        )

    rows = sorted(every if params["allowlisted"] else kept, key=order)
    if params["type"]:
        rows = [i for i in rows if i.get("type") == params["type"]]
    if params["shared"]:
        rows = [i for i in rows if i.get("otherIncidents")]
    page = rows[offset : offset + limit]
    doc.h(f"Indicators ({len(rows)})")
    doc.p("The worst reputation first. Times are UTC.")
    doc.table(
        [
            "Type",
            "Value",
            "Verdict",
            "Score (0-100)",
            "Sources flagging/checked",
            "Seen in",
            "Times",
            "First seen",
            "Last seen",
            "Other incidents",
            "Allowlisted",
        ],
        [
            [
                i.get("type"),
                address(i.get("value"), params),
                (i.get("reputation") or {}).get("verdict") or "never checked",
                (i.get("reputation") or {}).get("score"),
                f"{i['reputation'].get('flagged')}/{i['reputation'].get('checked')}" if i.get("reputation") else None,
                i.get("sources"),
                i.get("count"),
                _at(i.get("firstSeen")),
                _at(i.get("lastSeen")),
                i.get("otherIncidents"),
                bool(i.get("allowlisted")),
            ]
            for i in page
        ],
        limit=limit,
        total=len(rows),
    )
    # A value longer than a cell is written whole below the table.
    long = [i for i in page if len(str(i.get("value"))) > 200]
    for item in long:
        doc.line(f"Whole value of the {cell(item.get('type'), 10)}:")
        doc.untrusted(address(item.get("value"), params), "indicator value")
    for heading, key in (("Found by themselves", "found"), ("Removed, and not found again", "removed")):
        listed = found.get(key) or []
        doc.h(f"{heading} ({len(listed)})")
        doc.table(
            ["Type", "Value", "Read at", "When", "Removed by"],
            [
                [
                    r.get("type"),
                    address(r.get("value"), params),
                    r.get("path"),
                    when(r.get("removedAt") or r.get("foundAt")),
                    r.get("removedBy"),
                ]
                for r in listed
            ],
            limit=100,
        )
    scan = found.get("scan")
    if found:
        doc.kv(
            [
                ("Incident is read for indicators", bool(found.get("on"))),
                ("Last reading", scan.get("at") if scan else "never"),
                ("Last reading came from", (scan or {}).get("door")),
            ]
        )
    doc.data.update(
        {
            "total": len(every),
            "matching": len(rows),
            "indicators": [
                {"type": i.get("type"), "value": i.get("value"), "verdict": (i.get("reputation") or {}).get("verdict")}
                for i in page
            ],
        }
    )
    if page:
        doc.p("One indicator in full: the view `indicator`, with its `type` and `value`.")
    return doc


# --------------------------------------------------------------------------- #
# Timeline                                                                    #
# --------------------------------------------------------------------------- #
def _document_events(data: dict[str, Any], params: dict[str, Any]) -> list[dict[str, Any]]:
    """The dated events of the incident's own data, as the Timeline tab builds them (frontend/src/domain)."""
    out: list[dict[str, Any]] = []

    def stamp(value: Any) -> int | None:
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return int(value)
        try:
            return _ms(value)
        except ViewError:
            return None

    def held(section: str, key: str) -> list[dict]:
        return [item for item in (data.get(section) or {}).get(key) or [] if isinstance(item, dict)]

    def add(at: int | None, source: str, label: Any, detail: str, artifact: str | None = None) -> None:
        if at is not None:
            out.append({"at": at, "source": source, "label": label, "detail": detail, "artifact": artifact})

    for s in held("malware", "samples"):
        kind = (s.get("type") or {}).get("label") if isinstance(s.get("type"), dict) else s.get("type")
        add(
            stamp(s.get("importedAt")),
            "Sample (imported)",
            s.get("fileName") or s.get("sha256"),
            f"{kind or 'unknown type'} · {s.get('sha256')}",
            f"file-{s['sha256']}" if s.get("sha256") else None,
        )
    for m in held("mail", "messages"):
        add(
            stamp(m.get("date")) or stamp(m.get("importedAt")),
            "E-mail",
            m.get("subject") or m.get("fileName") or m.get("sha256"),
            f"from {address(m.get('from') or '?', params)} · verdict {m.get('verdict') or 'none'} "
            f"(score {m.get('score') or 0})",
            f"mail-{m['sha256']}" if m.get("sha256") else None,
        )
    for c in held("network", "captures"):
        name = (c.get("label") if c.get("kind") == "browser" else None) or c.get("fileName")
        start = stamp(c.get("first")) or stamp(c.get("createdAt"))
        what = "isolated browser session" if c.get("kind") == "browser" else "capture"
        add(start, "Network", name, f"{what} · {c.get('packets') or 0} packets")
        for h in c.get("held") or []:
            url = address(h.get("url"), params)
            add(stamp(h.get("time")), "Network", f"{h.get('method')} {url} (held, not sent)", f"held by Nik · {name}")
        for b in c.get("beacons") or []:
            at = int(b["first"] * 1000) if isinstance(b.get("first"), (int, float)) else start
            add(
                at,
                "Network",
                f"Beacon to {address(b.get('destination'), params)}:{b.get('port')} every {b.get('interval')} s "
                f"({b.get('count')}×)",
                str(name),
            )
    for u in held("urls", "scans"):
        if u.get("status") == "done":
            add(
                stamp(u.get("scannedAt") or u.get("importedAt")),
                "URL scan",
                address(u.get("url"), params),
                f"address scanned · verdict {u.get('verdict') or 'none'}",
            )
    out.sort(key=lambda e: (e["at"], e["source"], str(e["label"])))
    return out


@view(
    "incident.timeline",
    "The timeline of an incident (id: the incident's uuid): the host records in order of time, the dated events of "
    "its mails, samples, captures and URL scans, the flagged entries, and the gaps and bursts.",
    of="incident",
    params=(
        Param("from", "string", False, "From this time (ISO 8601 UTC, or milliseconds)"),
        Param("to", "string", False, "To this time (ISO 8601 UTC, or milliseconds)"),
        Param("all_time", "boolean", False, "Do not narrow to the incident's suspicious activity window", False),
        Param("kind", "string", False, "browser, commands, endpoint, eventlog, syslog or disk (disk only if asked)"),
        Param("q", "string", False, "Words to search in the host records"),
        Param("level", "integer", False, "Only records a rule matched at this level (1 to 5)"),
        Param("flagged", "boolean", False, "Only flagged host records", False),
        Param("order", "string", False, "`time` (oldest first) or `-time`", "time"),
        Param("limit", "integer", False, "How many host records (1 to 500)", 100),
        Param("after", "string", False, "The `next records` of the answer before, for the records after them"),
    ),
    large=True,
)
async def timeline(ask, incident_id: str, params: dict[str, Any]) -> Doc:
    doc, incident = await incident_head(ask, incident_id, "Timeline", "timeline")
    base = f"/api/incidents/{ask.seg(incident_id)}/evidence"
    start, end = _ms(params["from"]), _ms(params["to"])
    if start is None and end is None and not params["all_time"]:
        start, end = incident.get("suspiciousStart"), incident.get("suspiciousEnd")
    filters: dict[str, Any] = {"from": start, "to": end, "q": params["q"], "level": params["level"]}
    if params["flagged"]:
        filters["flagged"] = True
    if params["kind"]:
        filters["kind"] = params["kind"]
    else:
        filters["kindNot"] = "disk"
    limit = _clamp(params["limit"], 1, 500, 100)
    order = "-time" if params["order"] == "-time" else "time"
    archived = bool(incident.get("archivedAt"))
    doc.kv(
        [
            ("From (UTC)", _at(start) if start is not None else None),
            ("To (UTC)", _at(end) if end is not None else None),
            ("Kind", params["kind"] or "all but disk"),
            ("Search", params["q"]),
        ]
    )
    doc.p("Times are UTC.")
    summary = await ask.maybe(f"{base}/summary") or {}
    kinds = summary.get("kinds") or {}
    doc.h(f"Host evidence ({len(kinds)} kinds)")
    doc.table(
        ["Kind", "Files", "Records", "Rule matches by level 1/2/3/4/5", "Read in part, not seen", "Failed"],
        [
            [
                name,
                k.get("sources"),
                k.get("records"),
                "/".join(str((k.get("detections") or {}).get(str(n), 0)) for n in range(1, 6)),
                k.get("partial"),
                k.get("failed"),
            ]
            for name, k in sorted(kinds.items())
        ],
    )
    records: list[dict] = []
    page: dict[str, Any] = {}
    histogram: dict[str, Any] = {}
    if archived:
        doc.p("The incident is archived: its host records are not on the server any more.")
    else:
        page = await ask(f"{base}/records", order=order, limit=limit, cursor=params["after"], **filters)
        records = page.get("records") or []
        histogram = await ask(f"{base}/histogram", buckets=120, gapMinutes=120, burstFactor=5, **filters)
    doc.h(f"Host records ({len(records)} shown)")
    doc.kv(
        [
            (
                "Matching",
                f"{page.get('count')}{' or more' if page.get('countCapped') else ''}"
                if page.get("count") is not None
                else None,
            ),
            ("Without a time", histogram.get("undated") or None),
            ("Next records (parameter after)", page.get("next")),
        ]
    )
    doc.table(
        ["Time", "Kind", "Type", "Event", "Host", "User", "Channel", "Event id", "Level", "Flag", "Note", "Record id"],
        [
            [
                _at(r.get("ts")),
                r.get("kind"),
                r.get("type"),
                r.get("summary"),
                r.get("host"),
                r.get("username"),
                r.get("channel"),
                r.get("eventId"),
                r.get("level"),
                "flagged" if r.get("flagged") else None,
                r.get("note"),
                r.get("id"),
            ]
            for r in records
        ],
        limit=limit,
    )
    gaps = histogram.get("gaps") or []
    doc.h(f"Gaps of 2 hours or more with no host record ({len(gaps)})")
    doc.table(
        ["From", "To", "Minutes"],
        [[_at(g.get("from")), _at(g.get("to")), g.get("minutes")] for g in gaps],
        limit=20,
    )
    bursts = histogram.get("bursts") or []
    doc.h(f"Bursts, 5 times the usual or more ({len(bursts)})")
    doc.table(
        ["Slice from", "Records", "Times the usual"],
        [[_at(b.get("t")), b.get("count"), b.get("factor")] for b in bursts],
        limit=20,
    )
    events = [
        e
        for e in _document_events(incident.get("data") or {}, params)
        if (start is None or e["at"] >= start) and (end is None or e["at"] <= end)
    ]
    doc.h(f"Other events: mails, samples, captures, URL scans ({len(events)})")
    doc.table(
        ["Time", "Source", "Event", "Detail"],
        [[_at(e["at"]), e["source"], e["label"], e["detail"]] for e in events],
        limit=100,
    )
    linked = [e for e in events[:100] if e["artifact"]]
    for e in linked[:30]:
        doc.link("artifact", "artifact", e["artifact"], e["label"])
    flags = [f for f in (incident.get("flags") or {}).values() if isinstance(f, dict)]
    flags.sort(key=lambda f: (f.get("time") or 0, str(f.get("key"))))
    doc.h(f"Flagged entries of the incident ({len(flags)})")
    if not flags:
        doc.p("None.")
    for flag in flags[:60]:
        doc.line(f"- {_at(flag.get('time'))}, {cell(flag.get('section'), 40)}, {cell(flag.get('eventType'), 40)}:")
        url = address(flag["url"], params) if flag.get("url") else ""
        doc.untrusted(
            "\n".join(x for x in (str(flag.get("title") or flag.get("key") or ""), url) if x), "flagged entry"
        )
        for comment in flag.get("comments") or []:
            doc.line(f"Comment of {cell(comment.get('author') or 'unknown', 80)}:")
            doc.untrusted(comment.get("text") or "", "comment")
    if len(flags) > 60:
        doc.p(f"60 of {len(flags)} shown.")
    doc.link("related", "incident.evidence", incident.get("id"), "Host evidence")
    doc.data.update(
        {"records": len(records), "matching": page.get("count"), "next": page.get("next"), "events": len(events)}
    )
    return doc


# --------------------------------------------------------------------------- #
# Automation and mirror                                                       #
# --------------------------------------------------------------------------- #
@view(
    "incident.automation",
    "The playbook runs that worked on an incident (id: the incident's uuid), newest first, with the steps of the "
    "latest ones and what they gave, and the approvals and questions that wait.",
    of="incident",
    params=(
        Param("limit", "integer", False, "How many runs (1 to 200)", 50),
        Param("detail", "integer", False, "For how many of the latest runs the steps are written (0 to 15)", 5),
    ),
    permission=("automation.run",),
    large=True,
)
async def automation(ask, incident_id: str, params: dict[str, Any]) -> Doc:
    doc, incident = await incident_head(ask, incident_id, "Automation", "work_plan")
    limit = _clamp(params["limit"], 1, 200, 50)
    found = await ask(f"/api/incidents/{ask.seg(incident_id)}/runs", limit=limit)
    runs = found.get("runs") or []
    approvals = found.get("approvals") or []
    tasks = await ask.maybe("/api/tasks", which="all", status="open", incident=incident.get("id")) or {}
    questions = [t for t in tasks.get("tasks") or [] if t.get("kind") == "ask"]
    doc.p("Times are UTC.")
    doc.h(f"Approvals that wait ({len(approvals)})")
    if not approvals:
        doc.p("None.")
    for approval in approvals[:30]:
        doc.kv(
            [
                ("Approval", approval.get("id")),
                ("Playbook", approval.get("playbook")),
                ("Run", approval.get("runId")),
                ("Asked", approval.get("askedAt")),
                ("Waits until", approval.get("expiresAt") or "no limit"),
            ]
        )
        doc.line("Question:").untrusted(approval.get("question") or "", "approval question")
        if approval.get("detail"):
            doc.line("About:").untrusted(approval["detail"], "approval detail", limit=2_000)
        doc.line()
    if approvals:
        doc.link("related", "approvals", None, "Approvals")
    doc.h(f"Questions that wait ({len(questions)})")
    doc.table(
        ["Question", "For", "Due", "Choices", "Task id"],
        [
            [
                q.get("title"),
                q.get("for"),
                when(q.get("dueAt")),
                [c.get("label") for c in q.get("choices") or []],
                q.get("id"),
            ]
            for q in questions
        ],
        limit=50,
    )
    for question in questions[:20]:
        doc.link("item", "task", question.get("id"), question.get("title"))
    doc.h(f"Runs ({len(runs)})")
    doc.table(
        ["Playbook", "Version", "Status", "Started by", "Trigger", "Started", "Finished", "Error", "Run id"],
        [
            [
                r.get("playbook") or "a deleted playbook",
                r.get("version"),
                f"{r.get('status')}{' (interrupted)' if r.get('interrupted') else ''}"
                f"{' (dry run)' if r.get('dryRun') else ''}",
                r.get("startedBy"),
                r.get("trigger"),
                when(r.get("startedAt")),
                when(r.get("finishedAt")),
                r.get("error"),
                r.get("id"),
            ]
            for r in runs
        ],
        limit=limit,
    )
    for r in runs[:40]:
        doc.link("run", "playbook-run", r.get("id"), r.get("playbook"))
    for r in runs[: _clamp(params["detail"], 0, 15, 5)]:
        run = await ask.maybe(f"/api/automation/runs/{ask.seg(r['id'])}")
        if not run:
            continue
        names = {n.get("id"): n.get("name") or n.get("id") for n in (run.get("graph") or {}).get("nodes") or []}
        steps = run.get("steps") or []
        doc.h(f"Steps of the run of {r.get('playbook') or 'a deleted playbook'}, {r.get('startedAt')}", 3)
        doc.p(f"Run {r['id']}.")
        doc.table(
            ["Step", "Kind", "Status", "Way taken", "Try", "Item", "Finished"],
            [
                [
                    names.get(s.get("node"), s.get("node")),
                    s.get("kind"),
                    s.get("status"),
                    s.get("port"),
                    s.get("attempt"),
                    s.get("itemIndex"),
                    when(s.get("finishedAt")),
                ]
                for s in steps
            ],
            limit=60,
        )
        for s in [s for s in steps if s.get("error") or s.get("output") not in (None, "", {}, [])][:20]:
            doc.line(f"Step {cell(names.get(s.get('node'), s.get('node')), 80)}:")
            if s.get("error"):
                doc.untrusted(s["error"], "step error", limit=1_000)
            if s.get("output") not in (None, "", {}, []):
                doc.untrusted(s["output"], "step output", limit=1_000)
    doc.data.update({"runs": [r.get("id") for r in runs], "approvals": len(approvals), "questions": len(questions)})
    return doc


@view(
    "incident.mirror",
    "Whether an incident (id: the incident's uuid) is kept in step with an object of another product: which one, "
    "which way, the last read and send, the last problem and what waits to be sent.",
    of="incident",
)
async def mirror(ask, incident_id: str, params: dict[str, Any]) -> Doc:
    doc, incident = await incident_head(ask, incident_id, "Mirror")
    state = await ask(f"/api/incidents/{ask.seg(incident_id)}/mirror")
    doc.p("Times are UTC.")
    doc.h("State")
    if not state.get("mirrored"):
        doc.p("The incident is not mirrored.")
    else:
        direction = {"in": "incoming (read from there)", "out": "outgoing (sent there)", "both": "both ways"}
        doc.kv(
            [
                ("Connection", state.get("connection")),
                ("Id on the other side", state.get("id")),
                ("Direction", direction.get(state.get("direction"), state.get("direction"))),
                ("Direction comes from", state.get("origin")),
                ("Started by", state.get("startedBy")),
                ("Started", state.get("startedAt")),
                ("Last sync", state.get("lastSync")),
                ("Last read", state.get("lastPull")),
                ("Last send", state.get("lastPush")),
                ("Gone on the other side", bool(state.get("gone"))),
                ("Fed by what the connection fetches", bool(state.get("fed"))),
                ("Waiting to be sent", state.get("waiting")),
                ("Can", [name for name, on in sorted((state.get("can") or {}).items()) if on]),
            ]
        )
        if state.get("error"):
            doc.line("Last problem:").untrusted(state["error"], "mirror error")
    instances = state.get("instances") or []
    doc.h(f"Connections it can be mirrored with ({len(instances)})")
    doc.table(
        ["Name", "Connector", "Can send", "Comments", "Id"],
        [[i.get("name"), i.get("connector"), i.get("out"), i.get("comments"), i.get("id")] for i in instances],
    )
    # The queue is for who manages connectors: left out for the others.
    queue = await ask.maybe("/api/mirror/queue")
    if queue is not None:
        jobs = [j for j in queue.get("jobs") or [] if j.get("incidentId") == incident.get("id")]
        doc.h(f"Queue of what waits or could not be sent ({len(jobs)})")
        doc.table(
            ["Kind", "Connection", "Status", "Tries", "Error", "Created", "Created by"],
            [
                [
                    j.get("kind"),
                    j.get("connection"),
                    j.get("status"),
                    j.get("attempts"),
                    j.get("error"),
                    when(j.get("createdAt")),
                    j.get("createdBy"),
                ]
                for j in jobs
            ],
        )
    doc.data.update(
        {
            "mirrored": bool(state.get("mirrored")),
            "direction": state.get("direction"),
            "lastSync": state.get("lastSync"),
            "waiting": state.get("waiting"),
        }
    )
    return doc


# --------------------------------------------------------------------------- #
# Linked incidents, pages of the type, report                                 #
# --------------------------------------------------------------------------- #
@view(
    "incident.linked",
    "The incidents linked to one (id: the incident's uuid): those its field of related incidents names or that name "
    "it, and those that hold indicators it holds too, ten at most.",
    of="incident",
)
async def linked(ask, incident_id: str, params: dict[str, Any]) -> Doc:
    doc, incident = await incident_head(ask, incident_id, "Linked incidents")
    found = await ask(f"/api/incidents/{ask.seg(incident_id)}/linked")
    rows = found.get("incidents") or []
    # The route states no TLP: each linked incident is asked for its own.
    for row in rows:
        other = await ask.maybe(f"/api/incidents/{ask.seg(row.get('id'))}")
        doc.tlp("red" if other is None else other.get("tlp") or "amber")
    doc.h(f"Linked incidents ({found.get('total', len(rows))})")

    def shared(row: dict) -> str | None:
        named = [address(i[1] if isinstance(i, list) else i.get("value"), params) for i in row.get("indicators") or []]
        more = (row.get("shared") or 0) - len(named)
        return f"{', '.join(named)}{f' and {more} more' if more > 0 else ''}" if row.get("shared") else None

    doc.table(
        ["Number", "Name", "Status", "Severity", "Type", "Related by field", "Shared indicators", "Which", "Id"],
        [
            [
                number(r.get("number")),
                r.get("name"),
                r.get("status"),
                r.get("severity"),
                r.get("type"),
                r.get("related"),
                r.get("shared"),
                shared(r),
                r.get("id"),
            ]
            for r in rows
        ],
        total=found.get("total"),
    )
    for r in rows:
        doc.link("item", "incident.summary", r.get("id"), f"{number(r.get('number'))} {r.get('name')}")
    doc.data.update({"linked": [r.get("id") for r in rows], "total": found.get("total")})
    return doc


_SHOWN_BY = {
    "timeline": ("incident.timeline", "flags and notes in time"),
    "war_room": ("incident.war-room", "the War Room"),
    "work_plan": ("incident.work-plan", "the work plan"),
    "indicators": ("incident.indicators", "the indicators"),
    "linked": ("incident.linked", "the linked incidents"),
    "facts": ("incident.summary", "the facts of the incident"),
    "evidence": ("incident.evidence", "the files of evidence"),
    "stats": ("incident.evidence", "how much evidence there is"),
}


async def _chart(ask, incident_seg: str, widget: dict[str, Any]) -> str:
    """What a chart widget of a page is narrowed to; its figures count across incidents and are not written."""
    if not (widget.get("dashboard") and widget.get("widget")):
        return "- A chart that was not chosen yet."
    try:
        chart = await ask(
            f"/api/incidents/{incident_seg}/chart",
            dashboard=widget["dashboard"],
            widget=widget["widget"],
            field=widget.get("field") or "",
        )
    except ViewError as error:
        return f"- A chart that cannot be drawn: {cell(error.message, 300)}"
    board = cell((chart.get("board") or {}).get("name"), 80)
    if chart.get("empty"):
        return f"- Chart of the dashboard {board}: the incident holds nothing for {cell(chart.get('field'), 60)}."
    return (
        f"- Chart of the dashboard {board}, narrowed to {cell(chart.get('field'), 60)} = "
        f"{cell(chart.get('value'), 200)} (its figures are not in this view)."
    )


@view(
    "incident.pages",
    "What the pages of an incident's type show (id: the incident's uuid): the side panel, the widgets of the Summary "
    "and of each page of the type with the values of their fields, and the SLA timers.",
    of="incident",
    large=True,
)
async def pages(ask, incident_id: str, params: dict[str, Any]) -> Doc:
    doc, incident = await incident_head(ask, incident_id, "Pages of its type")
    seg = ask.seg(incident_id)
    values = await ask(f"/api/incidents/{seg}/fields")
    kind = await ask.maybe(f"/api/incident-types/{ask.seg(values.get('type'))}") or {}
    registry = {f.get("name"): f for f in (await ask("/api/fields")).get("fields") or []}
    held = values.get("fields") or {}
    layout = kind.get("layout") or {}
    sections = {s.get("id"): s for s in layout.get("sections") or []}
    doc.kv([("Type", kind.get("name")), ("Type id", values.get("type"))])
    doc.p("Times are UTC.")

    def section_values(section: dict) -> None:
        names = [n for n in section.get("fields") or [] if n in registry]
        if not names:
            doc.p("No field in this section.")
            return
        for name in names:
            label = registry[name].get("label") or name
            value = held.get(name)
            if value not in (None, "", [], {}) and _long(value):
                doc.line(f"- **{cell(label, 80)}:**").untrusted(value, f"field {name}")
            else:
                doc.line(f"- **{cell(label, 80)}:** {cell(value, 500)}")
        doc.line()

    for section in sections.values():
        if section.get("key"):
            doc.h(f"Side panel: {section.get('title')}")
            section_values(section)
    timers = (await ask(f"/api/incidents/{seg}/timers")).get("timers") or []
    doc.h(f"SLA timers ({len(timers)})")
    doc.table(
        ["Timer", "State", "Counted (s)", "Allowed (s)", "Left (s)", "Breached", "Business hours"],
        [
            [
                t.get("label"),
                t.get("state"),
                # What a running timer has counted depends on the clock: not written, so the view stays the same.
                None if t.get("state") == "running" else t.get("elapsedS"),
                t.get("dueS"),
                None if t.get("state") == "running" else t.get("remainingS"),
                t.get("breached"),
                t.get("business"),
            ]
            for t in timers
        ],
    )
    drawn = [("Summary", layout.get("grid"))]
    drawn += [(f"Page {p.get('name') or 'Page'}", p.get("grid") or []) for p in layout.get("pages") or []]
    for title, grid in drawn:
        if grid is None:
            # A type that drew no grid: the Summary is made from its sections.
            grid = [{"kind": "section", "section": s} for s, one in sections.items() if not one.get("key")]
            grid += [{"kind": "facts"}, {"kind": "timeline"}]
        doc.h(f"{title} ({len(grid)} widgets)")
        if not grid:
            doc.p("Nothing was put on this page.")
        for widget in grid:
            what = widget.get("kind")
            if what == "section":
                section = sections.get(widget.get("section")) or {}
                doc.h(f"Section {section.get('title') or widget.get('section')}", 3)
                section_values(section)
            elif what == "note":
                doc.h("Text", 3)
                doc.untrusted(widget.get("text") or "", "text of the page")
            elif what == "buttons":
                labels = [b.get("label") for b in widget.get("buttons") or []]
                doc.line(f"- Script buttons: {cell(labels)}").line()
            elif what == "chart":
                doc.line(await _chart(ask, seg, widget)).line()
            elif what == "timers":
                doc.line("- SLA timers (above).").line()
            elif what in _SHOWN_BY:
                target, said = _SHOWN_BY[what]
                doc.line(f"- Shows {said}: view {target}.").line()
                doc.link("widget", target, incident.get("id"), said)
            else:
                doc.line(f"- A widget of kind {cell(what, 40)}.").line()
    doc.data.update({"type": values.get("type"), "pages": [p.get("id") for p in layout.get("pages") or []]})
    return doc


_REPORT_SECTIONS = (
    ("summary", "Executive summary and key facts"),
    ("timeline", "Flagged events"),
    ("attack", "MITRE ATT&CK techniques"),
    ("iocs", "Indicators of compromise"),
    ("samples", "Malware samples"),
    ("mails", "E-mails"),
    ("network", "Network captures"),
    ("eventlogs", "Windows event logs"),
    ("notes", "Analyst notes"),
    ("evidence", "Evidence appendix (files and SHA-256)"),
)


@view(
    "incident.report",
    "The report screen of an incident (id: the incident's uuid): the saved settings (language, classification, "
    "scope, sections, executive summary). The report itself is not built by reading this.",
    of="incident",
)
async def report(ask, incident_id: str, params: dict[str, Any]) -> Doc:
    doc, incident = await incident_head(ask, incident_id, "Report")
    saved = incident.get("report") if isinstance(incident.get("report"), dict) else {}
    lang = saved.get("lang") if saved.get("lang") in ("en", "it") else "en"
    levels = ("clear", "green", "amber", "amber+strict", "red")
    tlp = saved.get("tlp") if saved.get("tlp") in levels else "amber"
    scope = "all" if saved.get("scope") == "all" else "flagged"
    chosen = saved.get("sections")
    chosen = chosen if isinstance(chosen, list) else [key for key, _ in _REPORT_SECTIONS]
    # A report classified higher than its incident holds what that level says.
    doc.tlp(tlp if saved.get("tlp") else incident.get("tlp") or "amber")
    doc.h("Settings")
    doc.kv(
        [
            ("Language", lang),
            ("Classification of the report", f"TLP:{tlp.upper()}"),
            ("Content", "everything" if scope == "all" else "only what is flagged"),
            ("Flagged items in the incident", len(incident.get("flags") or {})),
        ]
    )
    doc.h(f"Sections ({sum(1 for key, _ in _REPORT_SECTIONS if key in chosen)} of {len(_REPORT_SECTIONS)} chosen)")
    doc.table(["Section", "In the report"], [[title, key in chosen] for key, title in _REPORT_SECTIONS])
    doc.p("The table of evidence integrity is added unless it is unticked when the report is asked for.")
    doc.h("Executive summary")
    if saved.get("executiveSummary"):
        doc.untrusted(saved["executiveSummary"], "executive summary", limit=20_000)
    else:
        doc.p("None.")
    doc.data.update({"lang": lang, "tlp": tlp, "scope": scope, "sections": chosen})
    return doc


# --------------------------------------------------------------------------- #
# My tasks                                                                    #
# --------------------------------------------------------------------------- #
async def _state_tlps(ask, doc: Doc, incident_ids: list[str]) -> None:
    """The routes of tasks state no TLP: each incident behind them is asked for its own."""
    if len(incident_ids) > _TLP_ASKS:
        doc.tlp("red")
        return
    for incident_id in incident_ids:
        found = await ask.maybe(f"/api/incidents/{ask.seg(incident_id)}")
        doc.tlp("red" if found is None else found.get("tlp") or "amber")


@view(
    "tasks",
    "The My tasks page: the tasks that wait for the caller, or every open or closed task, with incident, state, "
    "due time and whom each is for.",
    params=(
        Param("which", "string", False, "`mine` (default), `open` (everyone's) or `closed`", "mine"),
        Param("limit", "integer", False, "How many tasks (1 to 200)", 50),
    ),
    large=True,
)
async def tasks_list(ask, params: dict[str, Any]) -> Doc:
    which = params["which"] or "mine"
    if which not in ("mine", "open", "closed"):
        raise ViewError(422, "which is mine, open or closed")
    limit = _clamp(params["limit"], 1, 200, 50)
    query = {"which": "mine"} if which == "mine" else {"which": "all", "status": which}
    rows = (await ask("/api/tasks", limit=500, **query)).get("tasks") or []
    counted = await ask("/api/tasks/count")
    if which == "closed":
        rows = rows[::-1]
    else:
        rows = sorted(
            rows, key=lambda t: (t.get("status") != "overdue", t.get("dueAt") or "~", t.get("createdAt") or "")
        )
    page = rows[:limit]
    doc = Doc(title="Tasks", web_url="/tasks")
    doc.line("# Tasks").line()
    doc.kv(
        [
            ("Shown", {"mine": "mine", "open": "all open", "closed": "closed"}[which]),
            ("Waiting for the caller", counted.get("mine")),
            ("Of them overdue", counted.get("overdue")),
        ],
        empty=True,
    )
    doc.h(f"Tasks ({len(rows)})")
    doc.p("Times are UTC.")
    doc.table(
        ["Title", "Kind", "State", "Due", "For", "Incident", "Incident id", "Created by", "Completed by", "Task id"],
        [
            [
                t.get("title"),
                t.get("kind"),
                t.get("status"),
                when(t.get("dueAt")),
                t.get("for"),
                f"{number(t.get('incidentNumber'))} {t.get('incidentName')}" if t.get("incidentId") else "no incident",
                t.get("incidentId"),
                t.get("createdBy"),
                t.get("completedBy"),
                t.get("id"),
            ]
            for t in page
        ],
        limit=limit,
        total=len(rows),
    )
    await _state_tlps(ask, doc, sorted({t["incidentId"] for t in page if t.get("incidentId")}))
    for t in page[:50]:
        doc.link("item", "task", t.get("id"), t.get("title"))
    doc.data.update({"which": which, "total": len(rows), "tasks": [t.get("id") for t in page]})
    return doc


@view(
    "task",
    "One task or question of the My tasks page (id: the task's id): instructions, what it asks for, what was "
    "answered, and what the War Room says of it.",
    of="task",
)
async def task(ask, task_id: str, params: dict[str, Any]) -> Doc:
    found = await ask(f"/api/tasks/{ask.seg(task_id)}")
    doc = Doc(title=f"Task: {cell(found.get('title'), 200)}", web_url=f"/tasks/{task_id}")
    doc.line(f"# Task: {cell(found.get('title'), 200)}").line()
    doc.p("Times are UTC.")
    doc.kv(
        [
            ("Id", found.get("id")),
            ("Kind", "question" if found.get("kind") == "ask" else found.get("kind")),
            ("State", found.get("status")),
            ("Due", found.get("dueAt")),
            ("For", found.get("for")),
            ("The caller may complete it", bool(found.get("mine"))),
            (
                "Incident",
                f"{number(found.get('incidentNumber'))} {found.get('incidentName')}"
                if found.get("incidentId")
                else "none",
            ),
            ("Incident id", found.get("incidentId")),
            ("Run", found.get("runId")),
            ("Created", found.get("createdAt")),
            ("Created by", found.get("createdBy")),
            ("Completed", found.get("completedAt")),
            ("Completed by", found.get("completedBy")),
        ]
    )
    doc.h("Instructions")
    if found.get("instructions"):
        doc.untrusted(found["instructions"], "task instructions", limit=20_000)
    else:
        doc.p("None.")
    choices = found.get("choices") or []
    asked = [[i.get("label"), i.get("type"), i.get("required")] for i in found.get("inputs") or []]
    asked += [[f.get("label"), f.get("type"), True] for f in found.get("fields") or []]
    doc.h("What it asks for")
    doc.kv([("Choices", [c.get("label") for c in choices])])
    doc.table(["Value", "Type", "Required"], asked)
    doc.h("Answer")
    if _answer(found):
        doc.untrusted(found["answer"], "task answer")
    else:
        doc.p("None.")
    entries = found.get("entries") or []
    doc.h(f"In the War Room ({len(entries)})")
    if not entries:
        doc.p("None.")
    for entry in entries:
        _entry(doc, entry, None)
    if found.get("incidentId"):
        await _state_tlps(ask, doc, [found["incidentId"]])
        doc.link("incident", "incident.summary", found["incidentId"], found.get("incidentName"))
        doc.link("incident", "incident.work-plan", found["incidentId"], "Work plan")
    if found.get("runId"):
        doc.link("run", "playbook-run", found["runId"])
    doc.data.update(
        {
            "id": found.get("id"),
            "status": found.get("status"),
            "incidentId": found.get("incidentId"),
            "dueAt": found.get("dueAt"),
        }
    )
    return doc
