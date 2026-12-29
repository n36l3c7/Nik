"""The views of host evidence: the files and their parse reports, the records, the detections, the histogram,
and the pages of the tabs Event logs, Endpoint, Disk, Browser and Commands.

Everything an original held was written outside Nik: a summary, a command line or a value of a record is one
line of a table, or a block of outside text under it when it is long or has more than one line.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from .. import Doc, Param, ViewError, cell, view
from .common import INCIDENT_VIEWS, address, incident_head, when

# The screens of the web app these views show (see ``screens.py``).
SCREENS: dict[str, tuple[str, ...] | str] = {
    "tab:evidence": (
        "incident.evidence",
        "incident.evidence-records",
        "incident.evidence-detections",
        "incident.evidence-histogram",
        "evidence-record",
    ),
    "tab:eventlogs": ("incident.event-logs", "incident.processes", "incident.logons"),
    "tab:endpoint": ("incident.endpoint",),
    "tab:disk": ("incident.disk",),
    "tab:browser": ("incident.browser",),
    "tab:commands": ("incident.commands",),
}

INCIDENT_VIEWS.extend(
    [
        ("evidence", "Host evidence: files and parse reports"),
        ("evidence-records", "Host evidence: records"),
        ("evidence-detections", "Host evidence: detections"),
        ("evidence-histogram", "Host evidence: histogram"),
        ("event-logs", "Event logs"),
        ("processes", "Processes"),
        ("logons", "Logons"),
        ("endpoint", "Endpoint artifacts"),
        ("disk", "Disk (NTFS)"),
        ("browser", "Browser"),
        ("commands", "Command history"),
    ]
)

SECTIONS = ("eventlog", "syslog", "endpoint", "browser", "commands", "disk")

# The keys of ``data`` each section's table asks for (12 at most).
FIELDS: dict[str, tuple[str, ...]] = {
    "eventlog": ("level",),
    "syslog": ("program", "CommandLine", "command", "source_ip", "message"),
    "commands": ("command", "program", "line"),
    "browser": ("url", "title", "name", "text", "domain", "referrerDomain", "totalBytes", "fileName"),
    "ntfs.mft": (
        "size",
        "isDirectory",
        "siBeforeFn",
        "streams",
        "zoneId",
        "siModified",
        "siMftModified",
        "siAccessed",
        "fnCreated",
        "fnModified",
        "fnMftModified",
        "fnAccessed",
    ),  # fmt: skip
    "ntfs.usnjrnl": ("name", "reasons", "fileEntry", "parentEntry"),
}

# The columns of the Endpoint page: (label, the keys of ``data`` it reads, the first that holds something).
ENDPOINT: dict[str, tuple[str, list[tuple[str, tuple[str, ...]]]]] = {
    "execution": (
        "Program execution",
        [
            ("Executable", ("name", "executable")),
            ("Path", ("path", "executable_path")),
            ("Runs", ("runCount", "run_count")),
            ("SHA-1", ("sha1",)),
            ("Artifact", ("source",)),
            ("Time is", ("ts_is",)),
        ],
    ),
    "persistence": (
        "Persistence",
        [
            ("Name", ("name",)),
            ("Type", ("kind", "type_label")),
            ("Command / target", ("command", "image_path", "service_dll")),
            ("Location", ("location", "start_label")),
            ("Time is", ("ts_is",)),
        ],
    ),
    "fileaccess": (
        "File and folder access",
        [
            ("Item", ("name", "app_name")),
            ("Target path", ("target", "path")),
            ("Evidence", ("kind", "jumplist", "drive_type")),
            ("Time is", ("ts_is",)),
        ],
    ),
    "usb": (
        "USB and devices",
        [
            ("Device", ("device", "friendly_name", "drive_letter")),
            ("Serial", ("serial",)),
            ("Vendor", ("vendor",)),
            ("Product", ("product",)),
            ("Event", ("connection",)),
            ("Time is", ("ts_is",)),
        ],
    ),
    "network": (
        "Network usage",
        [
            ("Application", ("app",)),
            ("User", ("user",)),
            ("Interface", ("interface_type",)),
            ("Bytes sent", ("bytes_sent",)),
            ("Bytes received", ("bytes_received",)),
            ("Bytes total", ("bytes_total",)),
            ("Bytes read", ("foreground_bytes_read",)),
            ("Bytes written", ("foreground_bytes_written",)),
        ],
    ),
}

SHELLS = ("bash", "zsh", "fish", "powershell")
LEVELS = {1: "informational", 2: "low", 3: "medium", 4: "high", 5: "critical"}
# The ``type`` filter of "Events that matter" for the logs of Linux and macOS.
SYSLOG_MATTER = "logon,logon_failed,sudo,account,process"
BROWSER_SECTIONS = {"events": "visit,download,search", "bookmarks": "bookmark", "shortcuts": "shortcut"}


def _p(name: str, description: str, type: str = "string", default: Any = None, required: bool = False) -> Param:  # noqa: A002
    return Param(name, type, required, description, default)


RANGE = (
    _p("from", "Only records at or after this time (ISO 8601, UTC, or milliseconds)"),
    _p("to", "Only records at or before this time (ISO 8601, UTC, or milliseconds)"),
)
PAGE = (
    _p("limit", "How many rows (1 to 500)", "integer", 50),
    _p("after", "The `after` the view before this one gave, for the records that follow"),
    _p("order", "`-time` (newest first, default) or `time`"),
)
NARROW = (
    _p("host", "Only this host"),
    _p("user", "Only this user name"),
    _p("q", "A text the record's summary holds"),
    _p("level", "Only records a detection of at least this level matched (1 to 5)", "integer"),
    _p("rule", "Only records this Sigma rule matched (the rule id)"),
    _p("flagged", "Only flagged records", "boolean", False),
)
ALL_TIME = _p(
    "all_time",
    "Do not keep to the incident's suspicious activity window (the screen's starting range)",
    "boolean",
    False,
)


# --- times and values ------------------------------------------------------------------


def _utc(value: Any) -> str:
    """A time of host evidence (milliseconds since 1970) as ISO 8601 UTC, or a dash."""
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return when(value)
    try:
        at = datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(milliseconds=int(value))
    except OverflowError:
        return str(value)
    millis = at.microsecond // 1000
    return at.strftime("%Y-%m-%dT%H:%M:%S") + (f".{millis:03d}Z" if millis else "Z")


def _ms(value: Any, name: str) -> int | None:
    """A time given by a caller (ISO 8601 or milliseconds), in milliseconds."""
    if value in (None, ""):
        return None
    if isinstance(value, int):
        return value
    text = str(value).strip()
    if text.isdigit() and len(text) <= 15:
        return int(text)
    try:
        at = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        raise ViewError(422, f"{name} is a time: ISO 8601 (UTC) or milliseconds") from None
    if at.tzinfo is None:
        at = at.replace(tzinfo=timezone.utc)
    return (at - datetime(1970, 1, 1, tzinfo=timezone.utc)) // timedelta(milliseconds=1)


def _limit(params: dict[str, Any], default: int = 50, most: int = 500) -> int:
    given = params.get("limit")
    return default if given is None else max(1, min(most, given))


def _level(value: Any) -> str | None:
    return f"{value} ({LEVELS[value]})" if value in LEVELS else None


def _long(value: Any) -> bool:
    return isinstance(value, str) and ("\n" in value.strip() or len(value) > 200)


def _rows_and_blocks(
    doc: Doc, columns: list[str], rows: list[list[Any]], ids: list[Any], what: str, total: int | None = None
) -> None:
    """A table whose long or many-line values are written under it, each as a block of outside text."""
    below: list[tuple[str, str]] = []
    shown = []
    for ident, row in zip(ids, rows, strict=True):
        line = []
        for name, value in zip(columns, row, strict=True):
            if _long(value):
                below.append((f"{what} {ident}, {name}", value))
                value = "(long: below)"
            line.append(value)
        shown.append(line)
    doc.table(columns, shown, limit=len(shown) or 1, total=total)
    for title, text in below:
        doc.line(f"{cell(title, 120)}:").untrusted(text, what, limit=4_000)
        doc.line()


def _range(
    doc: Doc, incident: dict[str, Any], params: dict[str, Any], *, window: bool
) -> tuple[int | None, int | None]:
    """The time range of a view: the one asked, or (as the screen starts) the incident's suspicious window."""
    start, end = _ms(params.get("from"), "from"), _ms(params.get("to"), "to")
    note = "asked"
    if window and start is None and end is None and not params.get("all_time") and not params.get("rule"):
        start = _ms(incident.get("suspiciousStart"), "from")
        end = _ms(incident.get("suspiciousEnd"), "to")
        note = "the incident's suspicious activity window; pass all_time=true for every record"
    if start is not None or end is not None:
        doc.kv(
            [("Time range (UTC)", f"{_utc(start) if start is not None else 'the start'} to "
              f"{_utc(end) if end is not None else 'the end'} ({note})")]
        )  # fmt: skip
    return start, end


def _filters(params: dict[str, Any], start: int | None, end: int | None) -> dict[str, Any]:
    """The filters of the list of records from the parameters of a view."""
    return {
        "host": params.get("host"),
        "username": params.get("user"),
        "q": params.get("q"),
        "level": params.get("level"),
        "rule": params.get("rule"),
        "flagged": True if params.get("flagged") else None,
        "from": start,
        "to": end,
    }


def _archived(doc: Doc, incident: dict[str, Any]) -> None:
    if incident.get("archivedAt"):
        doc.p("Archived incident: the records of host evidence are not loaded (only the files and their reports).")


# --- records ---------------------------------------------------------------------------


def _value(row: dict[str, Any], keys: tuple[str, ...]) -> Any:
    data = row.get("data") or {}
    for key in keys:
        if data.get(key) not in (None, ""):
            return data[key]
    return None


def _columns(shape: str, params: dict[str, Any], files: dict[str, str]) -> list[tuple[str, Any]]:
    """The columns of a table of records of one shape: (title, a function of the record)."""
    base: list[tuple[str, Any]] = [
        ("Record id", lambda r: r.get("id")),
        ("Time (UTC)", lambda r: _utc(r.get("ts"))),
    ]
    mark = [
        ("Detection level", lambda r: _level(r.get("level"))),
        ("Flagged", lambda r: "yes" if r.get("flagged") else None),
        ("Note", lambda r: r.get("note") or None),
        ("File id", lambda r: r.get("sourceId")),
    ]
    who = [("Host", lambda r: r.get("host")), ("User", lambda r: r.get("username"))]

    def data(*keys: str, hide: bool = False):
        def read(r: dict[str, Any]) -> Any:
            found = _value(r, keys)
            return address(found, params) if hide and found is not None else found

        return read

    def summary(r: dict[str, Any]) -> Any:
        text = r.get("summary") or ""
        return address(text, params) if r.get("kind") == "browser" else text

    said = [("Summary", summary)]
    if shape == "eventlog":
        middle = (
            who
            + [
                ("Channel", lambda r: r.get("channel")),
                ("Event id", lambda r: r.get("eventId")),
                ("Event level", data("level")),
            ]
            + said
        )
    elif shape == "syslog":
        middle = who + [
            ("Type", lambda r: r.get("type")),
            ("Program", data("program")),
            ("Message / command", lambda r: _value(r, ("CommandLine", "command", "message")) or r.get("summary")),
            ("Source address", data("source_ip", hide=True)),
        ]
    elif shape == "commands":
        middle = who + [
            ("Line", data("line")),
            ("Program", data("program")),
            ("Command", lambda r: _value(r, ("command",)) or r.get("summary")),
        ]
    elif shape == "browser":
        middle = [
            ("Type", lambda r: r.get("type")),
            ("Browser file", lambda r: files.get(r.get("sourceId"))),
            ("Title / URL", summary),
            ("Title or name", data("title", "name", "text")),
            ("URL", data("url", hide=True)),
            ("Domain", data("domain", hide=True)),
            ("Referrer domain", data("referrerDomain", hide=True)),
            ("Bytes", data("totalBytes")),
            ("File name", data("fileName")),
        ]
    elif shape == "ntfs.mft":
        middle = [
            ("Path", lambda r: str(r.get("summary") or "").removesuffix(" [deleted]")),
            ("Deleted", lambda r: "yes" if str(r.get("summary") or "").endswith(" [deleted]") else "no"),
            ("Size (bytes)", data("size")),
            ("Directory", data("isDirectory")),
            ("SI before FN (timestomp hint)", data("siBeforeFn")),
            ("Streams", data("streams")),
            ("Zone id", data("zoneId")),
        ] + [
            (label, data(key))
            for label, key in (
                ("Modified SI", "siModified"), ("MFT modified SI", "siMftModified"), ("Accessed SI", "siAccessed"),
                ("Created FN", "fnCreated"), ("Modified FN", "fnModified"), ("MFT modified FN", "fnMftModified"),
                ("Accessed FN", "fnAccessed"),
            )
        ]  # fmt: skip
    elif shape == "ntfs.usnjrnl":
        middle = [
            ("Name", data("name")),
            ("Reasons", data("reasons")),
            ("File entry", data("fileEntry")),
            ("Parent entry", data("parentEntry")),
        ]
    elif shape in ENDPOINT:
        middle = [("Source", lambda r: r.get("type"))] + [(label, data(*keys)) for label, keys in ENDPOINT[shape][1]]
        middle += who + said
    else:
        middle = [("Section", lambda r: r.get("kind")), ("Type", lambda r: r.get("type"))] + who + said
    return base + middle + mark


def _fields(shape: str) -> str | None:
    if shape in ENDPOINT:
        keys = list(dict.fromkeys(k for _label, names in ENDPOINT[shape][1] for k in names))[:12]
    else:
        keys = list(FIELDS.get(shape, ()))
    return ",".join(keys) or None


async def _records(
    doc: Doc,
    ask,
    incident_id: str,
    params: dict[str, Any],
    filters: dict[str, Any],
    *,
    shape: str = "",
    limit: int = 50,
    after: str | None = None,
    files: dict[str, str] | None = None,
) -> dict[str, Any]:
    """One page of the records route written as a table; the page itself is returned."""
    page = await ask(
        f"/api/incidents/{ask.seg(incident_id)}/evidence/records",
        **filters,
        order=params.get("order") or "-time",
        limit=limit,
        cursor=after,
        fields=_fields(shape),
    )
    rows = page.get("records") or []
    if page.get("count") is not None:
        doc.kv([("Records that match", f"{page['count']}{' or more' if page.get('countCapped') else ''}")])
    columns = _columns(shape, params, files or {})
    table = [[read(r) for _title, read in columns] for r in rows]
    # A column nothing fills is left out, but for the first two and the last.
    keep = [n for n in range(len(columns)) if n < 2 or any(row[n] not in (None, "", [], {}) for row in table)]
    _rows_and_blocks(
        doc,
        [columns[n][0] for n in keep],
        [[row[n] for n in keep] for row in table],
        [r.get("id") for r in rows],
        "record",
    )
    if page.get("next"):
        doc.p(f"{len(rows)} records shown; there are more: ask with after={page['next']}")
    for r in rows[: max(0, 50 - sum(1 for link in doc.links if link["kind"] == "evidence-record"))]:
        doc.link("item", "evidence-record", r.get("id"), f"Record {r.get('id')}", incident=incident_id)
    return page


def _how_to_open(doc: Doc, incident_id: str) -> None:
    doc.p(f"One record in full: view evidence-record/<record id> with incident={cell(incident_id, 80)}.")


async def _detections(
    doc: Doc, ask, incident_id: str, *, title: str = "Detections", limit: int = 20, **filters: Any
) -> list[dict[str, Any]]:
    """The Sigma rules that matched, one row for each."""
    found = await ask(f"/api/incidents/{ask.seg(incident_id)}/evidence/detections", limit=limit, **filters)
    rules = found.get("rules") or []
    doc.h(f"{title} ({found.get('total', 0)} rules, {found.get('detections', 0)} detections)")
    by_level = found.get("byLevel") or {}
    doc.kv([("By level", ", ".join(f"{LEVELS[int(n)]}: {c}" for n, c in sorted(by_level.items()) if c))])
    doc.table(
        ["Rule id", "Title", "Rule author", "Level", "ATT&CK tags", "Records", "First (UTC)", "Last (UTC)", "Hosts"],
        [
            [
                r.get("ruleId"),
                r.get("title"),
                r.get("author") or "no author named",
                _level(r.get("level")),
                r.get("tags"),
                r.get("count"),
                _utc(r.get("firstTs")),
                _utc(r.get("lastTs")),
                f"{', '.join(map(str, r.get('hosts') or []))} ({r.get('hostCount', 0)} in all)",
            ]
            for r in rules
        ],
        limit=limit,
        total=found.get("total"),
    )
    for r in rules[:30]:
        doc.link("item", "sigma-rule", r.get("ruleId"), r.get("title"))
    return rules


def _files_table(doc: Doc, sources: list[dict[str, Any]], *, title: str) -> None:
    doc.h(f"{title} ({len(sources)})")
    doc.table(
        ["File id", "File", "Section", "Kind of file", "Host", "User", "Profile", "State", "Read", "Kept",
         "First (UTC)", "Last (UTC)"],
        [
            [
                s.get("id"), s.get("fileName"), s.get("kind"), s.get("source"), s.get("host"), s.get("username"),
                s.get("profile"), s.get("state"), s.get("read"), s.get("kept"), _utc(s.get("firstTs")),
                _utc(s.get("lastTs")),
            ]
            for s in sources
        ],
        limit=100,
    )  # fmt: skip


async def _sources(ask, incident_id: str, kind: str | None = None) -> list[dict[str, Any]]:
    found = await ask(f"/api/incidents/{ask.seg(incident_id)}/evidence/sources", kind=kind)
    return found.get("sources") or []


async def _stack(ask, incident_id: str, field: str, **filters: Any) -> dict[str, Any]:
    """The values of a field with their counts, the common ones first."""
    return await ask(
        f"/api/incidents/{ask.seg(incident_id)}/evidence/stack",
        field=field,
        order="common",
        limit=filters.pop("limit", 100),
        **filters,
    )


def _counts(stack: dict[str, Any]) -> dict[str, int]:
    return {str(v["value"]): v["count"] for v in stack.get("values") or [] if v.get("value") not in (None, "")}


# --- the files -------------------------------------------------------------------------


@view(
    "incident.evidence",
    "The Evidence tab of an incident: every file of host evidence with its SHA-256, state and counts, its parse "
    "report (what was skipped and why), the collections and the counts per section. The id is the incident's uuid.",
    of="incident",
    large=True,
)
async def evidence_overview(ask, incident_id: str, params: dict[str, Any]) -> Doc:
    doc, incident = await incident_head(ask, incident_id, "Evidence", "evidence")
    _archived(doc, incident)
    base = f"/api/incidents/{ask.seg(incident_id)}/evidence"
    summary = await ask(f"{base}/summary")
    sources = await _sources(ask, incident_id)
    kinds = summary.get("kinds") or {}
    doc.h("Counts per section")
    doc.table(
        ["Section", "Files", "Records", "Read in part, not acknowledged", "Failed", "Being read", "Not here",
         "Processes", "Logons", "Detections by level"],
        [
            [
                name, k.get("sources"), k.get("records"), k.get("partial"), k.get("failed"), k.get("parsing"),
                k.get("absent"), k.get("processes"), k.get("logons"),
                ", ".join(f"{LEVELS[int(n)]}: {c}" for n, c in sorted((k.get("detections") or {}).items()) if c),
            ]
            for name, k in sorted(kinds.items())
        ],
    )  # fmt: skip

    # What the side list shows besides the machine's records: the files the other analysis screens hold.
    held = incident.get("data") or {}
    others = []
    for label, key, inner, name, detail in (
        ("Mail", "mail", "messages", "subject", "from"),
        ("Malware", "malware", "samples", "fileName", "type"),
        ("Network", "network", "captures", "fileName", "kind"),
        ("URL", "urls", "scans", "url", "host"),
    ):
        for item in (held.get(key) or {}).get(inner) or []:
            value = item.get(name) or item.get("fileName") or item.get("sha256")
            if key == "urls" and value:
                value = address(value, params)
            others.append([label, value, item.get(detail), item.get("verdict"), item.get("sha256") or item.get("id")])
    doc.h(f"Files of the other kinds of evidence ({len(others)})")
    doc.table(["Kind", "Name", "Detail", "Verdict", "Id"], others, limit=100)

    _files_table(doc, sources, title="Files of host evidence")
    collections = [s for s in sources if s.get("kind") == "collection"]
    for one in collections[:5]:
        found = await ask(f"{base}/collections/{ask.seg(one['id'])}", limit=50)
        members = found.get("members") or []
        doc.h(f"Collection {one.get('fileName')} ({found.get('total', len(members))} members)", 3)
        counts = found.get("counts")
        doc.kv([("Counts", counts), ("State", one.get("state")), ("Error", one.get("error"))])
        doc.table(
            ["Path", "Size", "Section", "Host", "User", "Imported", "Executable", "Skipped because"],
            [
                [m.get("path"), m.get("size"), m.get("kind"), m.get("host"), m.get("username"), m.get("imported"),
                 m.get("executable"), m.get("skip")]
                for m in members
            ],
            total=found.get("total"),
        )  # fmt: skip

    doc.h("Parse reports")
    if not sources:
        doc.p("None.")
    for source in sources[:25]:
        whole = await ask(f"{base}/sources/{ask.seg(source['id'])}")
        report = whole.get("report") or {}
        doc.h(f"{whole.get('fileName')} (file {whole.get('id')})", 3)
        seen = whole.get("seen") or {}
        doc.kv(
            [
                ("Original path", whole.get("filePath")),
                ("SHA-256", whole.get("sha256")),
                ("Size (bytes)", whole.get("size")),
                ("Parser", f"{whole.get('parser') or ''} {whole.get('parserVersion') or ''}".strip()),
                ("State", whole.get("state")),
                ("Read", whole.get("read")),
                ("Records in the file", whole.get("inFile")),
                ("Records read", whole.get("readCount")),
                ("Kept", whole.get("kept")),
                ("Duplicates not kept", whole.get("duplicates")),
                ("Skipped", whole.get("skipped")),
                ("Indicators", whole.get("indicators")),
                ("Imported before 7.0 (no report, no original)", True if whole.get("legacy") else None),
                ("Parser stopped before the end", True if report.get("ended") is False else None),
                ("Added (UTC)", whole.get("createdAt")),
                ("Added by", whole.get("createdBy")),
                ("Acknowledged by", seen.get("by")),
                ("Acknowledged at (UTC)", seen.get("at")),
                ("Artifact id", whole.get("artifactId")),
            ]
        )
        if seen.get("note"):
            doc.line("Note of the acknowledgement:").untrusted(seen["note"], "note")
        if whole.get("error"):
            doc.line("Error:").untrusted(whole["error"], "parser message")
        channels = report.get("channels") or {}
        doc.kv([("Records per channel", ", ".join(f"{k}: {v}" for k, v in sorted(channels.items())))])
        said = [
            ["skipped", reason, held.get("lost") or held.get("count"), (held.get("examples") or [{}])[0].get("detail")]
            for reason, held in sorted((report.get("reasons") or {}).items())
        ] + [
            ["note", reason, held.get("count"), held.get("detail")]
            for reason, held in sorted((report.get("notes") or {}).items())
        ]
        if said:
            doc.table(["What", "Reason", "Records", "Detail"], said)
    if len(sources) > 25:
        doc.p(f"Reports of 25 of {len(sources)} files shown.")
    doc.data.update(
        {
            "files": [{"id": s.get("id"), "sha256": s.get("sha256")} for s in sources[:100]],
            "file_count": len(sources),
            "records": {name: k.get("records") for name, k in sorted(kinds.items())},
            "read_in_part": summary.get("partialUnseen"),
        }
    )
    return doc


@view(
    "incident.evidence-records",
    "Records of the host evidence of an incident, newest first, with their time, host, user, summary and key fields. "
    "Narrow by section, type, file, host, user, channel, event id, rule, text and time; page with `after`. "
    "The id is the incident's uuid.",
    of="incident",
    params=(
        _p("section", "eventlog, syslog, endpoint, browser, commands or disk"),
        _p("type", "Record types, comma-separated (event, logon, visit, command, file…)"),
        _p("source_id", "Only this file (its id)"),
        _p("source", "Only this kind of file (ntfs.mft, powershell…)"),
        _p("channel", "Only this event log channel"),
        _p("event_id", "Only this event id", "integer"),
        *NARROW,
        *RANGE,
        *PAGE,
    ),
    large=True,
)
async def evidence_records(ask, incident_id: str, params: dict[str, Any]) -> Doc:
    doc, incident = await incident_head(ask, incident_id, "Evidence records", "evidence")
    _archived(doc, incident)
    section = params.get("section") or ""
    if section and section not in SECTIONS:
        raise ViewError(422, "section is one of " + ", ".join(SECTIONS))
    start, end = _range(doc, incident, params, window=False)
    filters = _filters(params, start, end) | {
        "kind": section or None,
        "type": params.get("type"),
        "sourceId": params.get("source_id"),
        "source": params.get("source"),
        "channel": params.get("channel"),
        "eventId": params.get("event_id"),
    }
    doc.h("Records")
    _how_to_open(doc, incident.get("id"))
    shape = params.get("source") if params.get("source") in FIELDS else section
    page = await _records(
        doc, ask, incident_id, params, filters, shape=shape or "", limit=_limit(params), after=params.get("after")
    )
    doc.data.update(
        {"count": page.get("count"), "after": page.get("next"), "records": [r.get("id") for r in page["records"]]}
    )
    return doc


@view(
    "evidence-record",
    "One record of host evidence in full: every field, its place in the original, its file, its detections, flag and "
    "note. The id is the record's number; `incident` is the incident's uuid.",
    of="record",
    params=(_p("incident", "The uuid of the incident the record is of", required=True),),
    large=True,
)
async def evidence_record(ask, record_id: str, params: dict[str, Any]) -> Doc:
    incident_id = params["incident"]
    doc, incident = await incident_head(ask, incident_id, "Evidence record", "evidence")
    record = await ask(f"/api/incidents/{ask.seg(incident_id)}/evidence/records/{ask.seg(record_id)}")
    source = record.get("source") or {}
    doc.h(f"Record {record.get('id')}")
    doc.kv(
        [
            ("Id", record.get("id")),
            ("Key", record.get("key")),
            ("Section", record.get("kind")),
            ("Type", record.get("type")),
            ("Time (UTC)", _utc(record.get("ts"))),
            ("Host", record.get("host")),
            ("User", record.get("username")),
            ("Channel", record.get("channel")),
            ("Event id", record.get("eventId")),
            ("Detection level", _level(record.get("level"))),
            ("Cut when it was kept", True if record.get("truncated") else None),
            ("Flagged", bool(record.get("flagged"))),
            ("File", source.get("fileName")),
            ("File id", source.get("id") or record.get("sourceId")),
            ("File SHA-256", source.get("sha256")),
            ("Parser", source.get("parser")),
            ("File read", source.get("read")),
            ("Place in the original", record.get("locator") or None),
        ]
    )
    summary = record.get("summary") or ""
    if record.get("kind") == "browser":
        summary = address(summary, params)
    doc.h("Summary", 3).untrusted(summary, "record summary")
    if record.get("note"):
        doc.h("Analyst note", 3).untrusted(record["note"], "note")
    data = record.get("data") or {}
    if record.get("kind") == "browser" and params.get("defang"):
        data = {k: address(v, params) if k in ("url", "domain", "referrerDomain") and v else v for k, v in data.items()}
    doc.h(f"Fields ({len(data)})")
    short = {k: v for k, v in data.items() if not _long(v) and not isinstance(v, (dict, list))}
    doc.table(["Field", "Value"], [[k, v] for k, v in sorted(short.items())], limit=200)
    for name in sorted(set(data) - set(short)):
        doc.line(f"Field {cell(name, 80)}:").untrusted(data[name], "record field")
        doc.line()
    detections = record.get("detections") or []
    doc.h(f"Detections ({len(detections)})")
    doc.table(
        ["Rule id", "Title", "Rule author", "Level", "ATT&CK tags", "Records of the correlation (keys)"],
        [
            [d.get("ruleId"), d.get("ruleTitle"), d.get("ruleAuthor") or "no author named", _level(d.get("level")),
             d.get("tags"), d.get("records") or None]
            for d in detections
        ],
    )  # fmt: skip
    for d in detections:
        doc.link("item", "sigma-rule", d.get("ruleId"), d.get("ruleTitle"))
    doc.link("list", "incident.evidence-records", incident.get("id"), "Records of this incident")
    doc.data.update(
        {
            "record": record.get("id"),
            "key": record.get("key"),
            "ts": record.get("ts"),
            "host": record.get("host"),
            "sha256": source.get("sha256"),
            "flagged": bool(record.get("flagged")),
        }
    )
    return doc


@view(
    "incident.evidence-detections",
    "What the Sigma rules found in the host evidence of an incident: each rule with level, author, number of records, "
    "times and hosts, and records it matched (more of them with `rule`). The id is the incident's uuid.",
    of="incident",
    params=(
        _p("section", "eventlog, syslog, endpoint, browser, commands or disk"),
        _p("source_id", "Only this file (its id)"),
        _p("source", "Only this kind of file"),
        _p("level", "Only detections of at least this level (1 to 5)", "integer"),
        _p("rule", "Show the records of this rule only (the rule id)"),
        _p("limit", "How many rules (1 to 500)", "integer", 100),
        _p("after", "With `rule`: the `after` the view before this one gave"),
    ),
    large=True,
)
async def evidence_detections(ask, incident_id: str, params: dict[str, Any]) -> Doc:
    doc, incident = await incident_head(ask, incident_id, "Detections", "evidence")
    _archived(doc, incident)
    narrow = {
        "kind": params.get("section"),
        "sourceId": params.get("source_id"),
        "source": params.get("source"),
    }
    rules = await _detections(doc, ask, incident_id, limit=_limit(params, 100), level=params.get("level"), **narrow)
    rule = params.get("rule")
    chosen = [r for r in rules if r.get("ruleId") == rule] if rule else rules[:8]
    if rule:
        doc.h("Records of the rule asked")
        _how_to_open(doc, incident.get("id"))
        await _records(doc, ask, incident_id, params, narrow | {"rule": rule}, limit=50, after=params.get("after"))
    elif chosen:
        doc.h(f"Records matched (the first {len(chosen)} rules, 5 records each)")
        _how_to_open(doc, incident.get("id"))
        for r in chosen:
            doc.h(f"Rule {r.get('ruleId')}: {r.get('title')}", 3)
            await _records(doc, ask, incident_id, params, narrow | {"rule": r.get("ruleId")}, limit=5)
    doc.data["rules"] = [{"id": r.get("ruleId"), "level": r.get("level"), "count": r.get("count")} for r in rules[:100]]
    return doc


@view(
    "incident.evidence-histogram",
    "The records of host evidence of an incident over time: a table of time slices with their counts per section, "
    "the quiet gaps and the bursts. The id is the incident's uuid.",
    of="incident",
    params=(
        _p("section", "eventlog, syslog, endpoint, browser, commands or disk"),
        _p("source_id", "Only this file (its id)"),
        _p("source", "Only this kind of file"),
        *NARROW,
        *RANGE,
        _p("buckets", "How many slices the range is cut into (10 to 500)", "integer", 100),
        _p("gap_minutes", "The shortest quiet stretch listed as a gap", "integer", 120),
        _p("burst_factor", "How many times the median makes a burst (2 to 1000)", "integer", 5),
    ),
    large=True,
)
async def evidence_histogram(ask, incident_id: str, params: dict[str, Any]) -> Doc:
    doc, incident = await incident_head(ask, incident_id, "Histogram of host evidence", "evidence")
    _archived(doc, incident)
    start, end = _range(doc, incident, params, window=False)
    found = await ask(
        f"/api/incidents/{ask.seg(incident_id)}/evidence/histogram",
        **_filters(params, start, end),
        kind=params.get("section"),
        sourceId=params.get("source_id"),
        source=params.get("source"),
        buckets=params.get("buckets"),
        gapMinutes=params.get("gap_minutes"),
        burstFactor=params.get("burst_factor"),
    )
    buckets = found.get("buckets") or []
    width = found.get("width") or 0
    doc.kv(
        [
            ("Records", found.get("total")),
            ("Records without a time", found.get("undated")),
            ("First slice from (UTC)", _utc(found.get("from")) if found.get("from") is not None else None),
            ("Range ends (UTC)", _utc(found.get("to")) if found.get("to") is not None else None),
            ("Width of a slice (seconds)", width / 1000 if width else None),
        ]
    )
    doc.h(f"Slices that hold records ({len(buckets)})")
    doc.table(
        ["Slice starts (UTC)", "Records", "Per section"],
        [
            [_utc(b.get("t")), b.get("count"), ", ".join(f"{k}: {v}" for k, v in sorted(b["byKind"].items()))]
            for b in buckets
        ],
        limit=500,
    )
    gaps = found.get("gaps") or []
    doc.h(f"Gaps with no record ({len(gaps)})")
    doc.table(
        ["From (UTC)", "To (UTC)", "Minutes"],
        [[_utc(g.get("from")), _utc(g.get("to")), g.get("minutes")] for g in gaps],
    )
    bursts = found.get("bursts") or []
    doc.h(f"Bursts ({len(bursts)})")
    doc.table(
        ["Slice starts (UTC)", "Records", "Times the median"],
        [[_utc(b.get("t")), b.get("count"), b.get("factor")] for b in bursts],
    )
    doc.data.update({"total": found.get("total"), "undated": found.get("undated"), "width_ms": width})
    return doc


# --- event logs ------------------------------------------------------------------------


@view(
    "incident.event-logs",
    "The Event logs tab: the log files and the time each covers, counts, channels, detections and the newest events "
    "(by default the events that matter in the suspicious window), Windows and Linux/macOS. "
    "The id is the incident's uuid.",
    of="incident",
    params=(
        _p("matter", "Keep to the events that matter (the screen's default)", "boolean", True),
        _p("channel", "Windows: only this channel"),
        _p("event_id", "Windows: only this event id", "integer"),
        *NARROW,
        *RANGE,
        ALL_TIME,
        *PAGE,
        _p("family", "`windows` or `syslog` (Linux and macOS); both when not given. `after` needs it."),
    ),
    large=True,
)
async def event_logs(ask, incident_id: str, params: dict[str, Any]) -> Doc:
    doc, incident = await incident_head(ask, incident_id, "Event logs", "eventlogs")
    _archived(doc, incident)
    family = params.get("family")
    if family and family not in ("windows", "syslog"):
        raise ViewError(422, "family is windows or syslog")
    if params.get("after") and not family:
        raise ViewError(422, "after goes with family")
    summary = await ask(f"/api/incidents/{ask.seg(incident_id)}/evidence/summary")
    matter = bool(params.get("matter")) and not params.get("rule")
    start, end = _range(doc, incident, params, window=True)
    for name, section, title in (("windows", "eventlog", "Windows event logs"), ("syslog", "syslog", "Syslog")):
        if family and family != name:
            continue
        counts = (summary.get("kinds") or {}).get(section) or {}
        sources = await _sources(ask, incident_id, section)
        doc.h(title)
        doc.kv(
            [
                ("Events kept", counts.get("records", 0)),
                ("Files", len(sources)),
                ("Files read in part, not acknowledged", counts.get("partial")),
                ("Processes (view incident.processes)", counts.get("processes")),
                ("Logons (view incident.logons)", counts.get("logons")),
            ]
        )
        _files_table(doc, sources, title=f"{title}: files and log coverage")
        doc.data[section] = {"records": counts.get("records", 0), "files": len(sources)}
        if not counts.get("records"):
            continue
        channels = _counts(await _stack(ask, incident_id, "channel", kind=section))
        if channels:
            doc.h(f"{title}: channels ({len(channels)})", 3)
            doc.table(["Channel", "Records"], [[k, v] for k, v in channels.items()], limit=50)
        flagged = await ask(
            f"/api/incidents/{ask.seg(incident_id)}/evidence/records", kind=section, flagged=True, limit=1
        )
        doc.kv([("Flagged events", flagged.get("count"))])
        await _detections(doc, ask, incident_id, title=f"{title}: detections", kind=section)
        filters = _filters(params, start, end) | {"kind": section}
        if matter:
            if section == "eventlog":
                filters["matter"] = True
            else:
                filters["type"] = SYSLOG_MATTER
        if section == "eventlog":
            filters |= {"channel": params.get("channel"), "eventId": params.get("event_id")}
        doc.h(f"{title}: events" + (" that matter (matter=false shows all)" if matter else ""))
        _how_to_open(doc, incident.get("id"))
        page = await _records(
            doc, ask, incident_id, params, filters, shape=section, limit=_limit(params), after=params.get("after")
        )
        doc.data[section].update({"matching": page.get("count"), "after": page.get("next")})
    return doc


def _process_row(p: dict[str, Any]) -> list[Any]:
    return [
        p.get("id"), _utc(p.get("startTs")), p.get("host"), p.get("name"), p.get("pid"), p.get("ppid"),
        p.get("parentId"), p.get("user"), p.get("commandLine"), _utc(p.get("endTs")), p.get("children"),
        _level(p.get("level")), p.get("detections"), p.get("recordId"),
    ]  # fmt: skip


PROCESS_COLUMNS = [
    "Process id", "Started (UTC)", "Host", "Name", "PID", "Parent PID", "Parent process id", "User", "Command line",
    "Ended (UTC)", "Children", "Chain level", "Detections", "Record id",
]  # fmt: skip


@view(
    "incident.processes",
    "The processes the logs of an incident show started: per host counts and a list with parent ids (the tree), "
    "command lines, users and times. `process` shows one with its ancestors and descendants. "
    "The id is the incident's uuid.",
    of="incident",
    params=(
        _p("process", "One process (its process id): detail and tree", "integer"),
        _p("host", "Only this host"),
        _p("user", "Only this user name"),
        _p("q", "A part of the image path or the command line"),
        _p("level", "Only processes a chain rule of at least this level matched (1 to 5)", "integer"),
        _p("roots", "Only processes whose parent is not in the evidence", "boolean", False),
        *RANGE,
        _p("limit", "How many processes (1 to 500)", "integer", 100),
        _p("after", "The `after` the view before this one gave"),
    ),
    large=True,
)
async def processes(ask, incident_id: str, params: dict[str, Any]) -> Doc:
    doc, incident = await incident_head(ask, incident_id, "Processes", "eventlogs")
    _archived(doc, incident)
    base = f"/api/incidents/{ask.seg(incident_id)}/evidence"
    if params.get("process") is not None:
        await _process_detail(doc, ask, base, incident, params["process"])
        return doc
    hosts = (await ask(f"{base}/processes/hosts")).get("hosts") or []
    doc.h(f"Hosts with processes ({len(hosts)})")
    doc.table(
        ["Host", "Processes", "First start (UTC)", "Last start (UTC)", "Roots", "Matched by chain rules",
         "Highest level"],
        [
            [h.get("host"), h.get("processes"), _utc(h.get("firstTs")), _utc(h.get("lastTs")), h.get("roots"),
             h.get("detections"), _level(h.get("level"))]
            for h in hosts
        ],
        limit=50,
    )  # fmt: skip
    start, end = _range(doc, incident, params, window=False)
    page = await ask(
        f"{base}/processes",
        host=params.get("host"),
        user=params.get("user"),
        q=params.get("q"),
        level=params.get("level"),
        roots=True if params.get("roots") else None,
        limit=_limit(params, 100),
        cursor=params.get("after"),
        **{"from": start, "to": end},
    )
    rows = page.get("processes") or []
    doc.h("Processes, by start time")
    if page.get("count") is not None:
        doc.kv([("Processes that match", page.get("count"))])
    _rows_and_blocks(doc, PROCESS_COLUMNS, [_process_row(p) for p in rows], [p.get("id") for p in rows], "process")
    doc.p(f"A process with its tree: this view with process=<process id>. {len(rows)} shown.")
    if page.get("next"):
        doc.p(f"There are more: ask with after={page['next']}")
    doc.data.update(
        {"hosts": [h.get("host") for h in hosts[:50]], "count": page.get("count"), "after": page.get("next")}
    )
    return doc


async def _process_detail(doc: Doc, ask, base: str, incident: dict[str, Any], process_id: int) -> None:
    tree = await ask(f"{base}/processes/{ask.seg(process_id)}/tree", up=32, down=4)
    node = tree["node"]
    doc.h(f"Process {node.get('id')}")
    doc.kv(
        [
            ("Image", node.get("image")),
            ("User", node.get("user")),
            ("Host", node.get("host")),
            ("Started (UTC)", _utc(node.get("startTs"))),
            ("Ended (UTC)", _utc(node.get("endTs"))),
            ("PID", node.get("pid")),
            ("Parent PID", node.get("ppid")),
            ("GUID", node.get("guid")),
            ("Logon id", node.get("logonId")),
            ("Integrity", node.get("integrity")),
            ("Chain level", _level(node.get("level"))),
            ("Record id", node.get("recordId")),
            ("File id", node.get("sourceId")),
        ]
        + [(f"Hash {name}", value) for name, value in sorted((node.get("hashes") or {}).items())]
    )
    doc.h("Command line", 3).untrusted(node.get("commandLine") or "", "command line")
    ghost = tree.get("ghost")
    if ghost:
        doc.h("Parent named by the log, not in the evidence", 3)
        doc.kv([("Image", ghost.get("image"))])
        doc.untrusted(ghost.get("commandLine") or "", "command line")
    for title, rows in (("Ancestors, root first", tree.get("ancestors") or []),):
        doc.h(f"{title} ({len(rows)})")
        _rows_and_blocks(doc, PROCESS_COLUMNS, [_process_row(p) for p in rows], [p.get("id") for p in rows], "process")
    below = tree.get("descendants") or []
    shown = below[:200]
    doc.h(f"Descendants, in tree order ({len(below)})")
    _rows_and_blocks(
        doc,
        ["Depth", *PROCESS_COLUMNS],
        [[p.get("depth"), *_process_row(p)] for p in shown],
        [p.get("id") for p in shown],
        "process",
        total=len(below),
    )
    if tree.get("cut"):
        doc.p("The walk stopped before the end of the tree: ask for a process further down or up.")
    if node.get("recordId") is not None:
        record = await ask.maybe(f"{base}/records/{ask.seg(node['recordId'])}")
        found = (record or {}).get("detections") or []
        doc.h(f"Detections on its record ({len(found)})")
        doc.table(
            ["Rule id", "Title", "Rule author", "Level", "ATT&CK tags"],
            [
                [d.get("ruleId"), d.get("ruleTitle"), d.get("ruleAuthor") or "no author named",
                 _level(d.get("level")), d.get("tags")]
                for d in found
            ],
        )  # fmt: skip
        for d in found:
            doc.link("item", "sigma-rule", d.get("ruleId"), d.get("ruleTitle"))
        doc.link("item", "evidence-record", node["recordId"], "Its record", incident=incident.get("id"))
    doc.data.update(
        {
            "process": node.get("id"),
            "pid": node.get("pid"),
            "host": node.get("host"),
            "record": node.get("recordId"),
            "hashes": node.get("hashes") or {},
        }
    )


@view(
    "incident.logons",
    "The logons of an incident's host evidence: the lateral-movement graph as a table of edges (from, to, count, "
    "failures, users, types, first and last) and the logons and attempts themselves. The id is the incident's uuid.",
    of="incident",
    params=(
        _p("host", "Logons recorded by this host"),
        _p("user", "Only this user name"),
        _p("source_host", "Only logons that came from this machine"),
        _p("source_ip", "Only logons that came from this address"),
        _p("logon_type", "Windows logon types, comma-separated (2, 3, 10…)"),
        _p("outcome", "success, failure, logoff, explicit or privileged (comma-separated)"),
        _p("q", "A part of the user, host, source or domain"),
        _p("min_count", "The fewest logons an edge of the graph has", "integer", 1),
        *RANGE,
        *PAGE,
    ),
    large=True,
)
async def logons(ask, incident_id: str, params: dict[str, Any]) -> Doc:
    doc, incident = await incident_head(ask, incident_id, "Logons", "eventlogs")
    _archived(doc, incident)
    base = f"/api/incidents/{ask.seg(incident_id)}/evidence"
    start, end = _range(doc, incident, params, window=False)
    shared = {
        "user": params.get("user"),
        "logonType": params.get("logon_type"),
        "outcome": params.get("outcome"),
        "from": start,
        "to": end,
    }
    graph = await ask(f"{base}/logons/graph", **shared, minCount=max(0, params.get("min_count") or 0))
    nodes = {n["id"]: n for n in graph.get("nodes") or []}
    edges = graph.get("edges") or []

    def name(node_id: str) -> str:
        node = nodes.get(node_id) or {}
        label = node.get("label") or node_id
        if node.get("kind") == "address":
            label = address(label, params)
        return f"{label} ({node.get('kind')}{', in evidence' if node.get('inEvidence') else ''})"

    doc.h(f"Lateral movement: edges ({len(edges)})")
    doc.p("From where a logon came (a machine or an address) to the machine that recorded it; local logons make none.")
    doc.table(
        ["From", "To", "Logons", "Failed", "Users (most frequent)", "Logon types", "First (UTC)", "Last (UTC)"],
        [
            [name(e["from"]), name(e["to"]), e.get("count"), e.get("failed"), e.get("users"), e.get("types"),
             _utc(e.get("firstTs")), _utc(e.get("lastTs"))]
            for e in edges
        ],
        limit=150,
    )  # fmt: skip
    if graph.get("cut"):
        doc.p("The graph was cut: only the busiest edges are given.")
    page = await ask(
        f"{base}/logons",
        **shared,
        host=params.get("host"),
        sourceHost=params.get("source_host"),
        sourceIp=params.get("source_ip"),
        q=params.get("q"),
        order=params.get("order") or "-time",
        limit=_limit(params),
        cursor=params.get("after"),
    )
    rows = page.get("logons") or []
    doc.h("Logons and attempts")
    if page.get("count") is not None:
        doc.kv([("Logons that match", page.get("count"))])
    doc.table(
        ["Time (UTC)", "Outcome", "User", "Domain", "Type", "From host", "From address", "Host", "Target host",
         "Method", "Status", "Record id"],
        [
            [
                _utc(g.get("ts")), g.get("outcome"), g.get("user"), g.get("domain"), g.get("logonType"),
                g.get("sourceHost"), address(g["sourceIp"], params) if g.get("sourceIp") else None, g.get("host"),
                g.get("targetHost"), g.get("method"), g.get("status"), g.get("recordId"),
            ]
            for g in rows
        ],
        limit=500,
    )  # fmt: skip
    _how_to_open(doc, incident.get("id"))
    if page.get("next"):
        doc.p(f"{len(rows)} logons shown; there are more: ask with after={page['next']}")
    doc.data.update(
        {
            "count": page.get("count"),
            "after": page.get("next"),
            "edges": [{"from": e["from"], "to": e["to"], "count": e["count"]} for e in edges[:50]],
        }
    )
    return doc


# --- endpoint --------------------------------------------------------------------------


@view(
    "incident.endpoint",
    "The Endpoint artifacts tab: program execution, persistence, file and folder access, USB devices and network "
    "usage read from the host, with counts and detections. `category` gives one in full. "
    "The id is the incident's uuid.",
    of="incident",
    params=(
        _p("category", "execution, persistence, fileaccess, usb, network or other; all (first rows) when not given"),
        _p("source", "Only this source (as the counts name it, e.g. windows.persistence.runkeys)"),
        *NARROW,
        *RANGE,
        ALL_TIME,
        *PAGE,
    ),
    large=True,
)
async def endpoint(ask, incident_id: str, params: dict[str, Any]) -> Doc:
    doc, incident = await incident_head(ask, incident_id, "Endpoint artifacts", "endpoint")
    _archived(doc, incident)
    category = params.get("category")
    if category and category not in (*ENDPOINT, "other"):
        raise ViewError(422, "category is one of " + ", ".join((*ENDPOINT, "other")))
    if params.get("after") and not (category or params.get("source")):
        raise ViewError(422, "after goes with category or source")
    sources = await _sources(ask, incident_id, "endpoint")
    counts = _counts(await _stack(ask, incident_id, "source", kind="endpoint"))

    def of(name: str) -> str:
        parts = name.split(".")
        return parts[1] if len(parts) > 2 and parts[1] in ENDPOINT else "other"

    totals: dict[str, int] = {}
    for name, n in counts.items():
        totals[of(name)] = totals.get(of(name), 0) + n
    _files_table(doc, sources, title="Files")
    doc.h("Records per category and source")
    doc.table(
        ["Category", "Source", "Records"],
        [[of(name), name, n] for name, n in sorted(counts.items(), key=lambda item: (of(item[0]), item[0]))],
    )
    await _detections(doc, ask, incident_id, kind="endpoint")
    start, end = _range(doc, incident, params, window=True)
    _how_to_open(doc, incident.get("id"))
    single = bool(category or params.get("source"))
    wanted = [category or of(params["source"])] if single else [c for c in (*ENDPOINT, "other") if totals.get(c)]
    if not wanted:
        doc.h("Entries").p("None.")
    after = {}
    for one in wanted:
        names = sorted(name for name in counts if of(name) == one)
        label = ENDPOINT[one][0] if one in ENDPOINT else "Other"
        doc.h(f"{label} ({totals.get(one, 0)} records)")
        filters = _filters(params, start, end) | {"kind": "endpoint", "source": params.get("source")}
        if not params.get("source"):
            if one == "other":
                # "Other" has no prefix that stands for all of it: one source at a time, as on the screen.
                if len(names) > 1:
                    doc.p(f"Sources here: {', '.join(cell(n, 80) for n in names)}. Ask with source=<name> for each.")
                filters["source"] = names[0] if names else "-"
            else:
                systems = [n.split(".")[0] for n in names]
                system = incident.get("os") if incident.get("os") in systems else (systems or ["windows"])[0]
                filters["sourcePrefix"] = f"{system}.{one}."
        page = await _records(
            doc,
            ask,
            incident_id,
            params,
            filters,
            shape=one,
            limit=_limit(params) if single else min(_limit(params), 20),
            after=params.get("after"),
        )
        after[one] = page.get("next")
    doc.data.update({"totals": totals, "sources": counts, "after": after if single else {}})
    return doc


# --- disk ------------------------------------------------------------------------------


@view(
    "incident.disk",
    "The Disk (NTFS) tab: the $MFT entries or the $J journal records of a volume, with counts, deleted entries, time "
    "span and detections. The id is the incident's uuid.",
    of="incident",
    params=(
        _p("file", "`mft` or `usn` ($J); the $MFT when it has records"),
        _p("state", "$MFT: `deleted` or `in-use`"),
        _p("reason", "$J: only records with this reason (FILE_CREATE, FILE_DELETE…)"),
        _p("q", "A text of the path or name"),
        _p("level", "Only records a detection of at least this level matched (1 to 5)", "integer"),
        _p("rule", "Only records this Sigma rule matched"),
        _p("flagged", "Only flagged records", "boolean", False),
        *RANGE,
        ALL_TIME,
        *PAGE,
    ),
    large=True,
)
async def disk(ask, incident_id: str, params: dict[str, Any]) -> Doc:
    doc, incident = await incident_head(ask, incident_id, "Disk (NTFS)", "disk")
    _archived(doc, incident)
    if params.get("file") not in (None, "mft", "usn"):
        raise ViewError(422, "file is mft or usn")
    if params.get("state") not in (None, "deleted", "in-use"):
        raise ViewError(422, "state is deleted or in-use")
    sources = await _sources(ask, incident_id, "disk")
    counts = _counts(await _stack(ask, incident_id, "source", kind="disk"))
    file = params.get("file") or ("usn" if counts.get("ntfs.usnjrnl") and not counts.get("ntfs.mft") else "mft")
    source = "ntfs.mft" if file == "mft" else "ntfs.usnjrnl"
    base = f"/api/incidents/{ask.seg(incident_id)}/evidence"
    _files_table(doc, sources, title="Files")
    doc.h("Counts")
    stats: list[tuple[str, Any]] = [
        ("$MFT entries", counts.get("ntfs.mft", 0)),
        ("$J journal records", counts.get("ntfs.usnjrnl", 0)),
    ]
    if counts.get(source):
        scope = {"kind": "disk", "source": source}
        if file == "mft":
            deleted = await ask(f"{base}/records", **scope, dataKey=["inUse"], dataValue=["false"], limit=1)
            stats.append(("Deleted $MFT entries", deleted.get("count")))
        span = await ask(f"{base}/histogram", **scope, buckets=10)
        if span.get("from") is not None:
            stats.append(("Time span of the records shown (UTC)", f"{_utc(span['from'])} to {_utc(span['to'])}"))
        flagged = await ask(f"{base}/records", **scope, flagged=True, limit=1)
        stats.append(("Flagged", flagged.get("count")))
    doc.kv(stats)
    await _detections(doc, ask, incident_id, kind="disk", source=source)
    start, end = _range(doc, incident, params, window=True)
    filters = _filters(params, start, end) | {"kind": "disk", "source": source}
    if file == "mft" and params.get("state"):
        filters |= {"dataKey": ["inUse"], "dataValue": ["true" if params["state"] == "in-use" else "false"]}
    if file == "usn" and params.get("reason"):
        filters["dataHas"] = [f"reasons:{params['reason']}"]
    doc.h("$MFT entries (time is the SI creation time)" if file == "mft" else "$J journal records")
    _how_to_open(doc, incident.get("id"))
    page = await _records(
        doc, ask, incident_id, params, filters, shape=source, limit=_limit(params), after=params.get("after")
    )
    doc.data.update({"file": file, "counts": counts, "matching": page.get("count"), "after": page.get("next")})
    return doc


# --- browser ---------------------------------------------------------------------------


@view(
    "incident.browser",
    "The Browser tab: history (visits, downloads, searches), bookmarks and shortcuts read from the browsers of the "
    "host, by browser and profile, with counts and detections. The id is the incident's uuid.",
    of="incident",
    params=(
        _p("browser", "chrome, firefox, edge, brave, opera or safari; all when not given"),
        _p("profile", "Only this profile"),
        _p("section", "`events` (visits, downloads, searches; default), `bookmarks` or `shortcuts`", default="events"),
        _p("type", "visit, download or search"),
        _p("q", "A text of the title or address"),
        _p("level", "Only records a detection of at least this level matched (1 to 5)", "integer"),
        _p("rule", "Only records this Sigma rule matched"),
        _p("flagged", "Only flagged records", "boolean", False),
        *RANGE,
        *PAGE,
    ),
    large=True,
)
async def browser(ask, incident_id: str, params: dict[str, Any]) -> Doc:
    doc, incident = await incident_head(ask, incident_id, "Browser", "browser")
    _archived(doc, incident)
    section = params.get("section") or "events"
    if section not in BROWSER_SECTIONS:
        raise ViewError(422, "section is events, bookmarks or shortcuts")
    sources = await _sources(ask, incident_id, "browser")
    _files_table(doc, sources, title="Files (kind of file is browser.part)")
    scope = {
        "kind": "browser",
        "sourcePrefix": f"{params['browser']}." if params.get("browser") else None,
        "profile": params.get("profile"),
    }
    types = _counts(await _stack(ask, incident_id, "type", **scope))
    domains = await _stack(ask, incident_id, "data.domain", **scope, type="visit", limit=20)
    doc.h("Counts")
    doc.kv(
        [
            ("Visits", types.get("visit", 0)),
            ("Downloads", types.get("download", 0)),
            ("Searches", types.get("search", 0)),
            ("Bookmarks", types.get("bookmark", 0)),
            ("Shortcuts", types.get("shortcut", 0)),
            ("Unique domains visited", f"{domains.get('distinct', 0)}{'+' if domains.get('distinctCapped') else ''}"),
        ]
    )
    top = _counts(domains)
    if top:
        doc.h("Most visited domains", 3)
        doc.table(["Domain", "Visits"], [[address(k, params), v] for k, v in top.items()])
    await _detections(doc, ask, incident_id, kind="browser")
    start, end = _range(doc, incident, params, window=False)
    filters = _filters(params, start, end) | scope | {"type": params.get("type") or BROWSER_SECTIONS[section]}
    doc.h({"events": "History", "bookmarks": "Bookmarks", "shortcuts": "Shortcuts"}[section])
    _how_to_open(doc, incident.get("id"))
    files = {s["id"]: f"{s.get('source')} / {s.get('profile') or 'Default'}" for s in sources}
    page = await _records(
        doc,
        ask,
        incident_id,
        params,
        filters,
        shape="browser",
        limit=_limit(params),
        after=params.get("after"),
        files=files,
    )
    doc.data.update({"types": types, "matching": page.get("count"), "after": page.get("next")})
    return doc


# --- command history -------------------------------------------------------------------


@view(
    "incident.commands",
    "The Command history tab: the commands of the shell histories of the host (bash, zsh, fish, PowerShell) with "
    "file, line, time, host and user, and detections. The id is the incident's uuid.",
    of="incident",
    params=(
        _p("shell", "bash, zsh, fish or powershell; all when not given"),
        *NARROW,
        *RANGE,
        *PAGE,
    ),
    large=True,
)
async def commands(ask, incident_id: str, params: dict[str, Any]) -> Doc:
    doc, incident = await incident_head(ask, incident_id, "Command history", "commands")
    _archived(doc, incident)
    shell = params.get("shell")
    if shell and shell not in SHELLS:
        raise ViewError(422, "shell is one of " + ", ".join(SHELLS))
    sources = await _sources(ask, incident_id, "commands")
    counts = _counts(await _stack(ask, incident_id, "source", kind="commands"))
    _files_table(doc, sources, title="History files")
    doc.h("Commands per shell")
    doc.table(["Shell", "Commands"], [[k, v] for k, v in sorted(counts.items())])
    await _detections(doc, ask, incident_id, kind="commands", source=shell)
    start, end = _range(doc, incident, params, window=False)
    filters = _filters(params, start, end) | {"kind": "commands", "source": shell}
    doc.h("Commands (those without a time come last, in file order)")
    _how_to_open(doc, incident.get("id"))
    # A history that keeps no times is read in its own order, as the screen does.
    dated = any(s.get("firstTs") is not None or s.get("lastTs") is not None for s in sources)
    asked = params if params.get("order") else params | {"order": "-time" if dated else "time"}
    page = await _records(
        doc, ask, incident_id, asked, filters, shape="commands", limit=_limit(params, 100), after=params.get("after")
    )
    doc.data.update({"shells": counts, "matching": page.get("count"), "after": page.get("next")})
    return doc
