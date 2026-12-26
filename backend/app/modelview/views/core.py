"""The incident list, the summary of an incident, and the search."""

from __future__ import annotations

from typing import Any

from .. import Doc, Param, cell, view
from .common import address, incident_head, number, when

# The screens of the web app these views show (see ``screens.py``).
SCREENS: dict[str, tuple[str, ...] | str] = {
    "rail:incidents": ("incidents",),
    "tab:summary": ("incident.summary",),
}


@view(
    "incidents",
    "The list of incidents, newest change first: number, name, status, severity, verdict, owner, TLP. "
    "`q` takes the query language.",
    params=(
        Param("q", "string", False, "A query in Nik's query language: `status:open severity:>=high`"),
        Param("limit", "integer", False, "How many incidents (1 to 200)", 50),
        Param("offset", "integer", False, "How many to pass over", 0),
        Param("archived", "string", False, "`exclude` (default), `include` or `only`", "exclude"),
    ),
    large=True,
)
async def incidents(ask, params: dict[str, Any]) -> Doc:
    limit = max(1, min(200, params["limit"] or 50))
    offset = max(0, params["offset"] or 0)
    found = await ask(
        "/api/incidents",
        view="summary",
        q=params["q"],
        limit=limit,
        offset=offset,
        archived=params["archived"] or "exclude",
    )
    rows = found.get("incidents", []) if isinstance(found, dict) else found
    total = found.get("total") if isinstance(found, dict) else None
    doc = Doc(title="Incidents", web_url="/incidents")
    doc.line("# Incidents").line()
    doc.kv(
        [
            ("Query", params["q"]),
            ("Shown", f"{len(rows)} from {offset + 1}" if rows else "none"),
            ("Matching in all", total),
        ]
    )
    doc.table(
        ["Number", "Name", "Status", "Severity", "Verdict", "Owner", "TLP", "Host", "Changed", "Id"],
        [
            [
                number(r.get("number")),
                r.get("name"),
                r.get("status"),
                r.get("severity"),
                r.get("verdict"),
                r.get("assignee"),
                r.get("tlp"),
                r.get("host"),
                when(r.get("updatedAt")),
                r.get("id"),
            ]
            for r in rows
        ],
        limit=limit,
    )
    doc.data["incidents"] = [
        {k: r.get(k) for k in ("id", "number", "name", "status", "severity", "verdict", "assignee", "tlp", "updatedAt")}
        for r in rows
    ]
    doc.data["total"] = total
    for r in rows[:50]:
        doc.link("item", "incident.summary", r.get("id"), f"{number(r.get('number'))} {r.get('name')}")
    return doc


@view(
    "incident.summary",
    "One incident: its facts (status, severity, verdict, owner, TLP, dates, fields), its notes and its flags.",
    of="incident",
)
async def incident_summary(ask, incident_id: str, params: dict[str, Any]) -> Doc:
    doc, incident = await incident_head(ask, incident_id, "Summary")
    doc.h("Facts")
    doc.kv(
        [
            ("Id", incident.get("id")),
            ("Number", number(incident.get("number"))),
            ("Type", incident.get("type")),
            ("Status", incident.get("status") or "open"),
            ("Severity", incident.get("severity")),
            ("Verdict", incident.get("verdict")),
            ("Verdict confidence (0-100)", incident.get("verdict_confidence")),
            ("Verdict given by", incident.get("verdict_source")),
            ("TLP", incident.get("tlp")),
            ("Owner", incident.get("assignee")),
            ("Ticket", incident.get("ticketId")),
            ("Host", incident.get("host")),
            ("User", incident.get("username")),
            ("Operating system", incident.get("os")),
            ("Created (UTC)", incident.get("createdAt")),
            ("Created by", incident.get("createdBy")),
            ("Changed (UTC)", incident.get("updatedAt")),
            ("Time zone it is read in", incident.get("tz")),
            ("Archived (UTC)", incident.get("archivedAt")),
        ]
    )
    source = incident.get("source") or {}
    if source.get("connector") or source.get("connection"):
        doc.kv([("Brought in by", f"{source.get('connector') or ''} {source.get('connection') or ''}".strip())])
    if incident.get("verdict_note"):
        doc.h("Verdict note", 3).untrusted(incident["verdict_note"], "verdict note")
    fields = incident.get("fields") or {}
    if fields:
        doc.h("Fields")
        # A value of a field may have been mapped from another system: it is evidence, not structure.
        for name in sorted(fields):
            value = fields[name]
            if isinstance(value, str) and (len(value) > 200 or "\n" in value):
                doc.line(f"- **{cell(name, 80)}:**").untrusted(value, f"field {name}")
            else:
                doc.line(f"- **{cell(name, 80)}:** {cell(value, 500)}")
        doc.line()
    notes = incident.get("notes") or []
    doc.h(f"Notes ({len(notes)})")
    if not notes:
        doc.p("None.")
    for note in notes[-100:]:
        doc.line(f"**{cell(note.get('author'), 80)}**, {when(note.get('createdAt'))} (note {cell(note.get('id'), 40)})")
        doc.untrusted(note.get("text") or "", "note")
    flags = incident.get("flags") or {}
    if flags:
        doc.h(f"Flagged items ({len(flags)})")
        doc.table(["Item", "Flag"], [[address(key, params), value] for key, value in sorted(flags.items())], limit=100)
    doc.data.update(
        {
            "verdict": incident.get("verdict"),
            "verdict_confidence": incident.get("verdict_confidence"),
            "assignee": incident.get("assignee") or None,
            "host": incident.get("host") or None,
            "username": incident.get("username") or None,
            "fields": fields,
            "notes": len(notes),
        }
    )
    return doc


@view(
    "search",
    "What the global search finds for `q`: incidents, indicators, samples and records of host evidence, "
    "with links to their views.",
    params=(Param("q", "string", True, "The words to look for (from 3 characters host evidence is searched too)"),),
)
async def search(ask, params: dict[str, Any]) -> Doc:
    found = await ask("/api/search", q=params["q"])
    doc = Doc(title=f"Search: {params['q']}", web_url="/")
    doc.line("# Search").line()
    doc.line("Searched for:").untrusted(params["q"], "search words")
    incidents_found = found.get("incidents") or []
    doc.h(f"Incidents ({len(incidents_found)})")
    doc.table(
        ["Number", "Name", "Host", "User", "Changed", "Archived", "Id"],
        [
            [
                number(i.get("number")),
                i.get("name"),
                i.get("host"),
                i.get("username"),
                when(i.get("updatedAt")),
                i.get("archived"),
                i.get("id"),
            ]
            for i in incidents_found
        ],
    )
    for i in incidents_found[:30]:
        doc.link("item", "incident.summary", i.get("id"), f"{number(i.get('number'))} {i.get('name')}")
    iocs = found.get("iocs") or []
    doc.h(f"Indicators ({len(iocs)})")
    doc.table(
        ["Type", "Value", "Incidents it is in"],
        [[i.get("type"), address(i.get("value"), params), i.get("incidents")] for i in iocs],
    )
    samples = found.get("samples") or []
    doc.h(f"Samples ({len(samples)})")
    doc.table(
        ["SHA-256", "File type", "Size"],
        [[s.get("sha256"), s.get("fileType") or s.get("type"), s.get("size")] for s in samples],
    )
    evidence = found.get("evidence") or []
    doc.h(f"Records of host evidence ({len(evidence)})")
    if found.get("evidenceCut"):
        doc.p("The search of host evidence was stopped before its end: there may be more.")
    for record in evidence:
        doc.line(
            f"- {number(record.get('incidentNumber'))} {cell(record.get('incidentName'), 80)}, "
            f"{cell(record.get('section'), 30)}, "
            f"{when(record.get('ts'))}, record {cell(record.get('id'), 40)}:"
        )
        doc.untrusted(record.get("summary") or "", "evidence record")
        if record.get("incidentId"):
            doc.link("incident", "incident.summary", record.get("incidentId"))
    doc.data.update({"query": params["q"], "incidents": [i.get("id") for i in incidents_found], "iocs": iocs})
    return doc
