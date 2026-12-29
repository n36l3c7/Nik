"""The analyses (mail, file, capture, URL), the artifacts and the indicator library.

Everything these views show was read from files and pages an attacker may have written. A short value is
a cell of a table or of a list, which is one line; anything longer is a block of outside text. No file,
no body of a request and no raw answer of a source is ever asked for.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

from .. import Doc, Param, ViewError, cell, defang, view
from .common import INCIDENT_VIEWS, address, incident_head, when

# The screens of the web app these views show (see ``screens.py``).
SCREENS: dict[str, tuple[str, ...] | str] = {
    "tab:mail": ("incident.mails", "mail"),
    "tab:malware": ("incident.samples", "sample", "sample.capabilities", "sample.code", "sample.script"),
    "tab:network": ("incident.captures", "capture"),
    "tab:urls": ("incident.url-scans", "url-scan"),
    "rail:artifacts": ("artifacts", "artifact"),
    "rail:iocs": ("indicators", "indicator", "indicator-lists"),
}

INCIDENT_VIEWS.extend(
    [("mails", "Mail Analysis"), ("samples", "Malware Analysis"), ("captures", "Network Analysis")]
    + [("url-scans", "URL Analysis")]
)

# The analysis view of each kind of artifact that has one; its id is the artifact's ``ref``.
_ANALYSIS_VIEW = {"file": "sample", "mail": "mail", "pcap": "capture", "url": "url-scan"}
_URL = re.compile(r"(?i)\bh(?:tt|xx)ps?://[^\s\"'<>)\]]+")
_PENDING = ("queued", "running", "indexing", "live")


# --- what the views of this module share -----------------------------------------------


def _text(value: Any, params: dict[str, Any]) -> str:
    """Outside text as it goes into a block: its addresses defanged when the caller asked."""
    text = "" if value is None else str(value)
    return _URL.sub(lambda found: defang(found.group()), text) if params.get("defang") else text


def _address(value: Any, params: dict[str, Any]) -> str | None:
    return address(value, params) if value else None


def _addresses(values: Any, params: dict[str, Any]) -> list[str]:
    return [address(v, params) for v in values or [] if v]


def _at(value: Any, scale: int = 1000) -> str | None:
    """A time the API gives as a number since 1970 (milliseconds, or seconds with ``scale=1``), in UTC."""
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return None
    try:
        return datetime.fromtimestamp(value / scale, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return None


def _date(value: Any) -> Any:
    """A time that some routes give as text (ISO 8601) and others as milliseconds since 1970."""
    return _at(value) or value


def _hex(value: Any) -> str:
    return f"0x{value:x}" if isinstance(value, int) else "—"


def _span(params: dict[str, Any], default: int, most: int) -> tuple[int, int]:
    given = params.get("limit")
    limit = default if given is None else max(1, min(most, given))
    return max(0, params.get("offset") or 0), limit


def _shown(doc: Doc, offset: int, count: int, total: int) -> None:
    if total > count:
        doc.p(f"{count} of {total} shown, from {offset + 1}." if count else f"None from {offset + 1}: {total} in all.")


def _refs(incident: dict[str, Any], section: str, key: str) -> list[dict[str, Any]]:
    held = ((incident.get("data") or {}).get(section) or {}).get(key)
    return [r for r in held if isinstance(r, dict)] if isinstance(held, list) else []


async def _levels(ask, doc: Doc, ids: Any) -> None:
    """State the TLP of the incidents something shown here belongs to, where the route that gave it states
    none. An incident without a level is AMBER; one that cannot be read, or too many of them, is RED."""
    wanted = sorted({str(i) for i in ids if i})
    if len(wanted) > 400:
        doc.tlp("red")
        return
    for start in range(0, len(wanted), 40):
        batch = wanted[start : start + 40]
        quoted = (i.replace("\\", "\\\\").replace('"', '\\"') for i in batch)
        found = await ask(
            "/api/incidents",
            view="summary",
            archived="include",
            limit=200,
            q=" or ".join(f'id:"{i}"' for i in quoted),
        )
        rows = found.get("incidents") or []
        if len(rows) < len(batch):
            doc.tlp("red")
        for row in rows:
            doc.tlp(row.get("tlp") or "amber")


async def _holders(ask, doc: Doc, incidents: list[dict[str, Any]]) -> None:
    """The incidents that hold the thing a view is about: listed, linked, and their TLP stated."""
    incidents = sorted(incidents, key=lambda i: str(i.get("id")))
    doc.h(f"Incidents that hold it ({len(incidents)})")
    doc.table(["Incident", "Id"], [[i.get("name"), i.get("id")] for i in incidents], limit=50)
    for item in incidents[:20]:
        doc.link("incident", "incident.summary", item.get("id"), item.get("name"))
    await _levels(ask, doc, [i.get("id") for i in incidents])
    # What no incident holds says nothing of its level: AMBER, like anything that states none.
    if not incidents:
        doc.tlp("amber")
    doc.data["incidents"] = [i.get("id") for i in incidents]


def _findings(value: Any) -> list[str]:
    return [f"{f.get('severity')}: {f.get('label')}" for f in value or []]


# --- mail ------------------------------------------------------------------------------


def _auth(analysis: dict[str, Any], method: str) -> str:
    """One check of the sender as one value: what Nik found and what a receiving server reported."""
    auth = analysis.get("auth") or {}
    own = (auth.get("verified") or {}).get(method) or {}
    reported = ((auth.get("reported") or {}).get("summary") or {}).get(method) or {}
    out = []
    if own.get("result"):
        out.append(f"{own['result']} (Nik)")
    if reported.get("result"):
        out.append(f"{reported['result']} ({'own server' if reported.get('trusted') else 'unverified header'})")
    return ", ".join(out) or "no result"


@view(
    "incident.mails",
    "Mail Analysis of an incident: its e-mails with subject, sender, recipients, date, verdict and score, "
    "SPF/DKIM/DMARC results and number of attachments. The id is the incident's uuid.",
    of="incident",
)
async def incident_mails(ask, incident_id: str, params: dict[str, Any]) -> Doc:
    doc, incident = await incident_head(ask, incident_id, "Mail Analysis", "mail")
    refs = _refs(incident, "mail", "messages")
    flags = incident.get("flags") or {}
    rows, data = [], []
    for index, ref in enumerate(refs[:100]):
        sha = str(ref.get("sha256") or "")
        # The recipients, the checks and the attachments are only in the analysis of each message.
        found = await ask.maybe(f"/api/mails/{ask.seg(sha)}") if sha and index < 30 else None
        analysis = (found or {}).get("analysis") or {}
        who = analysis.get("sender") or {}
        rows.append(
            [
                ref.get("subject") or ref.get("fileName"),
                _address(ref.get("from"), params),
                _addresses([r.get("address") for r in who.get("to") or []], params),
                when(_date(ref.get("date"))),
                (found or ref).get("verdict"),
                (found or ref).get("score"),
                _auth(analysis, "spf") if found else None,
                _auth(analysis, "dkim") if found else None,
                _auth(analysis, "dmarc") if found else None,
                len(analysis.get("attachments") or []) if found else None,
                ref.get("fileName"),
                bool(flags.get(f"mail:{sha}")),
                sha,
            ]
        )
        data.append({"sha256": sha, "verdict": rows[-1][4], "score": rows[-1][5]})
        if index < 50:
            doc.link("item", "mail", sha, ref.get("subject") or ref.get("fileName"))
    doc.h(f"E-mails ({len(refs)})")
    doc.table(
        ["Subject", "From", "To", "Date (UTC)", "Verdict", "Score (of 100)", "SPF", "DKIM", "DMARC"]
        + ["Attachments", "File", "Flagged", "SHA-256 (id)"],
        rows,
        limit=100,
        total=len(refs),
    )
    if len(refs) > 30:
        doc.p("Recipients, authentication and attachments are read for the first 30 only: open the others.")
    doc.data.update({"mails": data, "total": len(refs)})
    return doc


def _attachments(doc: Doc, items: list[dict[str, Any]], params: dict[str, Any], depth: int = 0) -> None:
    for item in items[:50]:
        hashes = item.get("hashes") or {}
        doc.h(f"Attachment {item.get('path')}: {item.get('name')}", 3)
        doc.kv(
            [
                ("Type, by its bytes", (item.get("type") or {}).get("label")),
                ("Declared type", item.get("contentType")),
                ("Size (bytes)", item.get("size")),
                ("Inline", item.get("inline") or None),
                ("SHA-256", hashes.get("sha256")),
                ("SHA-1", hashes.get("sha1")),
                ("MD5", hashes.get("md5")),
                ("Findings", _findings(item.get("findings"))),
                ("QR codes point to", _addresses(item.get("qrCodes"), params)),
            ]
        )
        archive = item.get("archive")
        if archive:
            doc.kv(
                [
                    ("Files in the archive", archive.get("total")),
                    ("Encrypted", bool(archive.get("encrypted"))),
                    ("Password that works", archive.get("password")),
                ]
            )
            doc.table(
                ["Entry", "Size (bytes)", "Type", "Risky"],
                [
                    [e.get("name"), e.get("size"), (e.get("type") or {}).get("label"), bool(e.get("risky"))]
                    for e in archive.get("entries") or []
                ],
                limit=60,
                total=archive.get("total"),
            )
        macros = item.get("macros")
        if macros:
            doc.kv([("VBA modules", macros.get("modules")), ("Suspicious in the macros", macros.get("suspicious"))])
            if macros.get("source"):
                doc.line("Macro source:").untrusted(_text(macros["source"], params), "macro source", limit=6_000)
        calendar = item.get("calendar")
        if calendar:
            doc.kv([(f"Calendar {k}", calendar.get(k)) for k in ("summary", "organizer", "dtstart", "location")])
            doc.kv([("Calendar links", _addresses(calendar.get("urls"), params))])
        pdf = item.get("pdf")
        if pdf:
            doc.kv([("PDF actions", pdf.get("actions")), ("PDF links", _addresses(pdf.get("urls"), params))])
        nested = item.get("message")
        if nested and depth < 3:
            who = (nested.get("sender") or {}).get("from") or {}
            doc.h("Attached message", 4)
            doc.kv(
                [
                    ("Subject", nested.get("subject")),
                    ("From", _address(who.get("address"), params)),
                    ("Verdict", f"{nested.get('verdict')} ({nested.get('score')} of 100)"),
                    ("Findings", _findings(nested.get("findings"))),
                ]
            )
            body = (nested.get("body") or {}).get("text")
            if body:
                doc.untrusted(_text(body, params), "attached mail body", limit=3_000)
            _attachments(doc, nested.get("attachments") or [], params, depth + 1)


@view(
    "mail",
    "The analysis of one e-mail: verdict and reasons, sender, SPF/DKIM/DMARC, the received chain, headers, "
    "body text, links, attachments with hashes and the indicators found. The id is the message's SHA-256.",
    of="mail",
    large=True,
)
async def mail(ask, sha256: str, params: dict[str, Any]) -> Doc:
    found = await ask(f"/api/mails/{ask.seg(sha256)}")
    analysis = found.get("analysis") or {}
    who = analysis.get("sender") or {}
    body = analysis.get("body") or {}
    sha = found.get("sha256") or sha256
    doc = Doc(title=f"E-mail {sha[:12]}", web_url=f"/artifacts/mail-{sha}")
    doc.line("# E-mail analysis").line()
    doc.kv(
        [
            ("SHA-256", sha),
            ("Subject", found.get("subject")),
            ("Format", found.get("format")),
            ("Size (bytes)", found.get("size")),
            ("Verdict", found.get("verdict")),
            ("Score (of 100)", found.get("score")),
            ("Analysed by an older engine", found.get("stale") or None),
            ("Added (UTC)", _date(found.get("createdAt"))),
            ("Added by", found.get("createdBy")),
        ]
    )
    findings = analysis.get("findings") or []
    doc.h(f"Why this verdict ({len(findings)})")
    doc.table(
        ["Points", "Severity", "Finding"],
        [[f.get("points"), f.get("severity"), _text(f.get("label"), params)] for f in findings],
    )
    sender = who.get("from") or {}
    doc.h("Sender")
    doc.kv(
        [
            ("From name", sender.get("name")),
            ("From address", _address(sender.get("address"), params)),
            ("Reply-To", _addresses([r.get("address") for r in who.get("replyTo") or []], params)),
            ("Return-Path", _address(who.get("returnPath"), params)),
            ("Sender", _address(who.get("sender"), params)),
            ("To", _addresses([r.get("address") for r in who.get("to") or []], params)),
            ("Cc", _addresses([r.get("address") for r in who.get("cc") or []], params)),
            ("Date (UTC)", _date(who.get("date"))),
            ("Message-ID", who.get("messageId")),
            ("Client", who.get("client")),
            ("Sending IP", _address(analysis.get("originIp"), params)),
            ("Client IP (X-Originating-IP)", _address(who.get("originatingIp"), params)),
        ]
    )
    pressure = body.get("pressure") or []
    if pressure:
        doc.h("Pressure in the text")
        doc.table(["Kind", "Phrases"], [[p.get("kind"), p.get("phrases")] for p in pressure])

    auth = analysis.get("auth") or {}
    verified = auth.get("verified") or {}
    reported = auth.get("reported") or {}
    doc.h("Authentication")
    rows = []
    for method in ("spf", "dkim", "dmarc"):
        own = verified.get(method) or {}
        told = (reported.get("summary") or {}).get(method) or {}
        rows.append(
            [
                method.upper(),
                own.get("result") or "not checked",
                _text(" ".join(str(own.get(k) or "") for k in ("domain", "policy", "detail")).strip(), params),
                told.get("result"),
                ("own server" if told.get("trusted") else "unverified header") if told else None,
            ]
        )
    doc.table(["Check", "Nik, through DNS", "Detail", "Reported by receiving servers", "Trust in the report"], rows)
    signatures = (verified.get("dkim") or {}).get("signatures") or []
    if len(signatures) > 1:
        doc.table(
            ["DKIM domain", "Selector", "Result"],
            [[s.get("domain"), s.get("selector"), s.get("result")] for s in signatures],
        )
    if reported.get("entries") and not any(e.get("trusted") for e in reported["entries"]):
        doc.p("No Authentication-Results header comes from a trusted server: the sender may have written them.")

    route = analysis.get("route") or []
    doc.h(f"Received chain, sender first ({len(route)} hops)")
    doc.table(
        ["From", "IP", "By", "With", "Time (UTC)", "Delay (ms)", "Clock goes back", "Private IP"],
        [
            [
                h.get("from"),
                _address(h.get("ip"), params),
                h.get("by"),
                h.get("with"),
                _at(h.get("time")),
                h.get("delayMs"),
                bool(h.get("backwards")),
                h.get("privateIp"),
            ]
            for h in route
        ],
        limit=30,
    )
    headers = analysis.get("headers") or []
    doc.h(f"All headers ({len(headers)})")
    if headers:
        doc.untrusted(_text("\n".join(f"{n}: {v}" for n, v in headers), params), "mail headers", limit=12_000)
    else:
        doc.p("None.")

    remote = body.get("remoteImages") or []
    doc.h("Body")
    doc.kv(
        [
            ("Has an HTML part", bool(body.get("hasHtml"))),
            ("Elements with text hidden from the reader", body.get("hiddenElements")),
            ("Remote images", len(remote)),
            ("Tracking pixels", _addresses([i.get("url") for i in remote if i.get("tracking")][:20], params)),
        ]
    )
    if body.get("text"):
        doc.untrusted(_text(body["text"], params), "mail body", limit=20_000)
    else:
        doc.p("No text.")

    links = sorted(analysis.get("links") or [], key=lambda x: -len(x.get("findings") or []))
    doc.h(f"Links ({len(links)})")
    doc.table(
        ["Target", "Shown as", "Kind", "Reads as", "Unwrapped from", "Findings", "Allowlisted"],
        [
            [
                _address(x.get("target"), params),
                _text(x.get("text"), params),
                x.get("kind"),
                _address(x.get("displayHost"), params) if x.get("displayHost") != x.get("host") else None,
                x.get("gateway"),
                [_text(f, params) for f in _findings(x.get("findings"))],
                bool(x.get("allowlisted")),
            ]
            for x in links
        ],
        limit=100,
    )
    attachments = analysis.get("attachments") or []
    doc.h(f"Attachments ({len(attachments)})")
    if attachments:
        _attachments(doc, attachments, params)
    else:
        doc.p("None.")
    iocs = analysis.get("iocs") or []
    doc.h(f"Indicators found ({len(iocs)})")
    doc.table(
        ["Type", "Value", "Where"],
        [[i.get("type"), address(i.get("value"), params), i.get("where")] for i in iocs],
        limit=200,
    )
    await _holders(ask, doc, found.get("incidents") or [])
    doc.link("artifact", "artifact", f"mail-{sha}")
    doc.data.update(
        {
            "sha256": sha,
            "verdict": found.get("verdict"),
            "score": found.get("score"),
            "from": sender.get("address"),
            "originIp": analysis.get("originIp"),
            "attachments": [(a.get("hashes") or {}).get("sha256") for a in attachments[:50]],
        }
    )
    return doc


# --- files -----------------------------------------------------------------------------


@view(
    "incident.samples",
    "Malware Analysis of an incident: its samples (files) with type, size, entropy, verdict and hashes. "
    "The id is the incident's uuid.",
    of="incident",
)
async def incident_samples(ask, incident_id: str, params: dict[str, Any]) -> Doc:
    doc, incident = await incident_head(ask, incident_id, "Malware Analysis", "malware")
    refs = _refs(incident, "malware", "samples")
    flags = incident.get("flags") or {}
    rows, data = [], []
    for index, ref in enumerate(refs[:100]):
        sha = str(ref.get("sha256") or "")
        found = await ask.maybe(f"/api/artifacts/{ask.seg('file-' + sha)}") if sha and index < 30 else None
        rows.append(
            [
                ref.get("fileName"),
                (ref.get("type") or {}).get("label"),
                ref.get("size"),
                ref.get("entropy"),
                (found or {}).get("verdict"),
                (found or {}).get("score"),
                when(_date(ref.get("importedAt"))),
                ref.get("importedBy"),
                bool(flags.get(f"sample:{sha}")),
                ref.get("md5"),
                sha,
            ]
        )
        data.append({"sha256": sha, "verdict": (found or {}).get("verdict")})
        if index < 50:
            doc.link("item", "sample", sha, ref.get("fileName"))
    doc.h(f"Samples ({len(refs)})")
    doc.table(
        ["File name", "Type", "Size (bytes)", "Entropy (of 8)", "Verdict", "Score", "Imported (UTC)", "By"]
        + ["Flagged", "MD5", "SHA-256 (id)"],
        rows,
        limit=100,
        total=len(refs),
    )
    doc.data.update({"samples": data, "total": len(refs)})
    return doc


def _job(doc: Doc, state: dict[str, Any], what: str) -> bool:
    """The state of a job of a worker; True when it is done and there is something to read."""
    status = state.get("status")
    if status == "done":
        return True
    if status in _PENDING:
        said = f"Not analysed yet: the {what} is {status}."
    elif status == "error":
        said = f"Not analysed: the {what} failed."
    elif status == "unsupported":
        said = f"The {what} does not read files of this type."
    elif not state.get("configured", True):
        said = f"Not analysed: the worker of the {what} is not configured."
    else:
        said = f"Not analysed yet: the {what} has not been run."
    doc.p(said)
    work = state.get("work") or {}
    doc.kv(
        [
            ("Requested (UTC)", state.get("requestedAt")),
            ("Attempts", work.get("attempts")),
            ("Interrupted (UTC)", work.get("interruptedAt")),
            ("Note", work.get("note")),
        ]
    )
    if state.get("error"):
        doc.untrusted(state["error"], "worker error", limit=1_000)
    return False


async def _sample_head(ask, sha256: str, what: str) -> tuple[Doc, dict[str, Any], dict[str, Any]]:
    """The sample a view is about, its artifact (name, verdict, tags) and the start of the document."""
    found = await ask(f"/api/samples/{ask.seg(sha256)}")
    sha = found.get("sha256") or sha256
    artifact = await ask.maybe(f"/api/artifacts/{ask.seg('file-' + sha)}") or {}
    doc = Doc(title=f"{what}: sample {sha[:12]}", web_url=f"/artifacts/file-{sha}")
    doc.line(f"# {cell(what, 80)}").line()
    doc.kv([("File name", artifact.get("name")), ("SHA-256", sha)])
    doc.data["sha256"] = sha
    if what != "Sample":
        doc.link("parent", "sample", sha, "The sample")
    return doc, found, artifact


@view(
    "sample",
    "The static analysis of one file: hashes, verdict, entropy, structure (sections, imports), YARA matches, "
    "printable strings and indicators. `q` searches the strings of the whole file. The id is the SHA-256.",
    of="sample",
    params=(
        Param("q", "string", False, "Only the strings that hold this text"),
        Param("limit", "integer", False, "How many strings (1 to 500)", 100),
        Param("offset", "integer", False, "How many strings to pass over", 0),
    ),
    large=True,
)
async def sample(ask, sha256: str, params: dict[str, Any]) -> Doc:
    doc, found, artifact = await _sample_head(ask, sha256, "Sample")
    sha = doc.data["sha256"]
    analysis = found.get("analysis") or {}
    hashes = analysis.get("hashes") or {}
    kind = analysis.get("type") or found.get("type") or {}
    script = analysis.get("script")
    structure = analysis.get("structure")
    doc.kv(
        [
            ("SHA-1", found.get("sha1")),
            ("MD5", found.get("md5")),
            ("SHA-512", hashes.get("sha512")),
            ("Type", kind.get("label")),
            ("Size (bytes)", found.get("size")),
            ("Entropy (of 8)", analysis.get("entropy")),
            ("Bytes above entropy 7.0", analysis.get("highEntropyBytes")),
            ("Verdict", artifact.get("verdict")),
            ("Score", artifact.get("score")),
            ("What the verdict says", artifact.get("detail")),
            ("Windows script", (script or {}).get("label")),
            ("Added (UTC)", _date(found.get("createdAt"))),
            ("Added by", found.get("createdBy")),
        ]
    )
    doc.link("detail", "sample.capabilities", sha, "Capabilities (capa)")
    doc.link("detail", "sample.code", sha, "Code")
    if script:
        doc.link("detail", "sample.script", sha, "Script")

    blocks = analysis.get("entropyBlocks") or []
    doc.h(f"Entropy by block ({len(blocks)})")
    high = [b for b in blocks if (b.get("entropy") or 0) >= 7.0]
    doc.kv([("Highest block", max((b.get("entropy") or 0 for b in blocks), default=None))])
    doc.line("Blocks above 7.0:").line()
    doc.table(
        ["Offset", "Size (bytes)", "Entropy"],
        [[_hex(b.get("offset")), b.get("size"), b.get("entropy")] for b in high],
        limit=40,
    )

    doc.h("Structure")
    if not structure:
        doc.p("No executable structure.")
    else:
        doc.kv(
            [
                (label, structure.get(key))
                for label, key in (
                    ("Format", "format"),
                    ("64-bit", "is64"),
                    ("Machine", "machine"),
                    ("CPU", "cpu"),
                    ("Kind", "type"),
                    ("DLL", "isDll"),
                    ("Driver", "isDriver"),
                    ("Subsystem", "subsystem"),
                    ("Compiled (UTC)", "compiledAt"),
                    ("Entry point", "entryPoint"),
                    ("Image base", "imageBase"),
                    ("Imphash", "imphash"),
                    ("Signed", "signed"),
                    ("Rich header", "richHeader"),
                    ("Checksum valid or absent", "checksumOk"),
                    ("PDB path", "pdbPath"),
                    ("Interpreter", "interpreter"),
                    ("Stripped", "stripped"),
                    ("Encrypted", "encrypted"),
                    ("Rpaths", "rpaths"),
                    ("Warnings", "warnings"),
                )
            ]
        )
        sections = structure.get("sections") or []
        doc.h(f"Sections ({len(sections)})", 3)
        doc.table(
            ["Name", "VA", "Offset", "Raw size", "Entropy", "Executable", "Writable"],
            [
                [
                    s.get("name"),
                    _hex(s.get("virtualAddress")),
                    _hex(s.get("rawOffset")),
                    s.get("rawSize"),
                    s.get("entropy"),
                    bool(s.get("executable")),
                    bool(s.get("writable")),
                ]
                for s in sections
            ],
            limit=60,
        )
        libraries: dict[str, list[str]] = {}
        for item in structure.get("imports") or []:
            names = libraries.setdefault(str(item.get("library") or ""), [])
            if item.get("name"):
                names.append(str(item["name"]))
        doc.h(f"Imports ({structure.get('importCount') or 0})", 3)
        doc.table(
            ["Library", "Functions"],
            [[library, cell(names, 800)] for library, names in libraries.items()],
            limit=60,
        )
        exports = structure.get("exports") or []
        doc.h(f"Exports ({structure.get('exportCount') or len(exports)})", 3)
        doc.table(["Name", "Address"], [[e.get("name"), _hex(e.get("address"))] for e in exports], limit=60)
        if structure.get("resources"):
            doc.kv([("Resources", [f"{r.get('type')} x {r.get('count')}" for r in structure["resources"]])])

    matches = analysis.get("yara") or []
    doc.h(f"YARA matches ({len(matches)})")
    doc.table(
        ["Rule", "Namespace", "Severity", "Description", "Tags", "Matched only once decoded", "Strings hit"],
        [
            [
                m.get("rule"),
                m.get("namespace"),
                (m.get("meta") or {}).get("severity"),
                (m.get("meta") or {}).get("description"),
                m.get("tags"),
                bool(m.get("decoded")),
                m.get("strings"),
            ]
            for m in matches
        ],
        limit=60,
    )

    offset, limit = _span(params, 100, 500)
    stored = analysis.get("strings") or []
    total = analysis.get("stringsTotal") or len(stored)
    if params.get("q"):
        searched = await ask(f"/api/samples/{ask.seg(sha)}/strings", q=params["q"], offset=offset, limit=limit)
        page, total = searched.get("items") or [], searched.get("total") or 0
        doc.h(f"Strings that hold the searched text ({total})")
    else:
        page = stored[offset : offset + limit]
        doc.h(f"Printable strings ({total}; the first {len(stored)} are kept with the analysis)")
    if page:
        lines = "\n".join(
            f"{_hex(s.get('offset'))} {s.get('encoding')} {_text(str(s.get('value'))[:300], params)}" for s in page
        )
        doc.untrusted(lines, "strings of the sample", limit=20_000)
    else:
        doc.p("None.")
    _shown(doc, offset, len(page), total)

    iocs = analysis.get("iocs") or []
    doc.h(f"Indicators found ({len(iocs)})")
    doc.table(
        ["Kind", "Value", "Offset", "Only once decoded"],
        [[i.get("kind"), address(i.get("value"), params), _hex(i.get("offset")), bool(i.get("decoded"))] for i in iocs],
        limit=150,
    )
    await _holders(ask, doc, found.get("incidents") or [])
    doc.link("artifact", "artifact", f"file-{sha}")
    doc.data.update(
        {
            "sha1": found.get("sha1"),
            "md5": found.get("md5"),
            "size": found.get("size"),
            "type": kind.get("id"),
            "entropy": analysis.get("entropy"),
            "verdict": artifact.get("verdict"),
            "yara": [m.get("rule") for m in matches[:30]],
        }
    )
    return doc


@view(
    "sample.capabilities",
    "What capa found a file can do: capabilities with their ATT&CK and MBC ids and where in the code. "
    "The id is the sample's SHA-256.",
    of="sample",
    large=True,
)
async def sample_capabilities(ask, sha256: str, params: dict[str, Any]) -> Doc:
    doc, found, _artifact = await _sample_head(ask, sha256, "Capabilities")
    sha = doc.data["sha256"]
    state = await ask(f"/api/samples/{ask.seg(sha)}/capabilities")
    doc.data["status"] = state.get("status")
    if _job(doc, state, "capa analysis"):
        code = await ask(f"/api/samples/{ask.seg(sha)}/code")
        functions = [f for f in code.get("functions") or [] if f.get("kind") != "import"]
        items = state.get("capabilities") or []
        engine = state.get("engine") or {}
        doc.kv(
            [
                ("Engine", f"{engine.get('name') or 'capa'} {engine.get('version') or ''}".strip()),
                ("Format", state.get("format")),
                ("Architecture", state.get("arch")),
                ("Operating system", state.get("os")),
                ("Finished (UTC)", state.get("finishedAt")),
            ]
        )
        rows = []
        for item in items:
            addresses = item.get("addresses") or []
            if item.get("scope") == "file" or not addresses:
                where = "whole file"
            else:
                inside = sorted(
                    {
                        f"{f.get('name')} ({_hex(f.get('addr'))})"
                        for a in addresses
                        for f in functions
                        if f.get("addr", 0) <= a < f.get("addr", 0) + max(1, f.get("size") or 0)
                    }
                )
                where = ", ".join(inside[:5] or [_hex(a) for a in addresses[:5]])
                if len(inside or addresses) > 5:
                    where += f" and {len(inside or addresses) - 5} more"
            attack = [
                " ".join(str(a.get(k) or "") for k in ("id", "tactic", "technique", "subtechnique")).strip()
                for a in item.get("attack") or []
            ]
            mbc = [
                " ".join(str(m.get(k) or "") for k in ("id", "objective", "behavior", "method")).strip()
                for m in item.get("mbc") or []
            ]
            rows.append([item.get("name"), item.get("namespace"), attack, mbc, where, bool(item.get("custom")) or None])
        doc.h(f"Capabilities ({len(items)})")
        doc.table(["Capability", "Namespace", "ATT&CK", "MBC", "Found in", "Admin rule"], rows, limit=300)
        doc.data["capabilities"] = len(items)
        doc.data["attack"] = sorted({str(a.get("id")) for i in items for a in i.get("attack") or []})
    await _levels(ask, doc, [i.get("id") for i in found.get("incidents") or []])
    if not found.get("incidents"):
        doc.tlp("amber")
    return doc


def _address_of(text: str) -> int:
    try:
        return int(text.strip(), 0)
    except ValueError:
        raise ViewError(422, "function is the address of a function: 0x401000") from None


@view(
    "sample.code",
    "The Code view of an executable file: its functions, and with `function` (an address) the disassembly and "
    "decompiled code of one. The id is the sample's SHA-256.",
    of="sample",
    params=(
        Param("function", "string", False, "The address of one function, such as 0x401000"),
        Param("limit", "integer", False, "How many functions (1 to 500)", 100),
        Param("offset", "integer", False, "How many functions to pass over", 0),
    ),
    large=True,
)
async def sample_code(ask, sha256: str, params: dict[str, Any]) -> Doc:
    doc, found, _artifact = await _sample_head(ask, sha256, "Code")
    sha = doc.data["sha256"]
    await _levels(ask, doc, [i.get("id") for i in found.get("incidents") or []])
    if not found.get("incidents"):
        doc.tlp("amber")
    wanted = _address_of(params["function"]) if params.get("function") else None
    state = await ask(f"/api/samples/{ask.seg(sha)}/code")
    doc.data["status"] = state.get("status")
    if not _job(doc, state, "disassembly"):
        return doc
    functions = sorted(state.get("functions") or [], key=lambda f: f.get("addr") or 0)
    notes = (await ask(f"/api/samples/{ask.seg(sha)}/annotations")).get("annotations") or []
    notes_at = {n.get("addr"): n for n in notes}
    info = state.get("info") or {}
    doc.kv(
        [
            ("Architecture", info.get("arch")),
            ("Bits", info.get("bits")),
            ("Operating system", info.get("os")),
            ("Entry point", _hex(state.get("entry"))),
            ("Function list cut short", state.get("truncated") or None),
        ]
    )

    def name_of(function: dict[str, Any]) -> Any:
        return (notes_at.get(function.get("addr")) or {}).get("name") or function.get("name")

    if wanted is None:
        offset, limit = _span(params, 100, 500)
        page = functions[offset : offset + limit]
        doc.h(f"Functions ({len(functions)})")
        doc.table(
            ["Address", "Name", "Kind", "Size", "Blocks", "Complexity", "Called by", "Calls", "Analyst comment"],
            [
                [
                    _hex(f.get("addr")),
                    name_of(f),
                    f.get("kind"),
                    f.get("size"),
                    f.get("blocks"),
                    f.get("cc"),
                    f.get("indegree"),
                    [c.get("name") or _hex(c.get("addr")) for c in f.get("calls") or []],
                    (notes_at.get(f.get("addr")) or {}).get("comment"),
                ]
                for f in page
            ],
            limit=limit,
        )
        _shown(doc, offset, len(page), len(functions))
        doc.data["functions"] = len(functions)
        return doc

    function = next((f for f in functions if f.get("addr") == wanted), None)
    if function is None:
        raise ViewError(404, "No function of this sample starts at this address")
    note = notes_at.get(wanted) or {}
    doc.h(f"Function {_hex(wanted)}: {name_of(function)}")
    doc.kv(
        [
            ("Kind", function.get("kind")),
            ("Size (bytes)", function.get("size")),
            ("Name given by the analysis", function.get("name") if note.get("name") else None),
            ("Calls", [f"{c.get('name')} ({_hex(c.get('addr'))})" for c in function.get("calls") or []]),
        ]
    )
    if note.get("comment"):
        doc.line("Analyst comment:").untrusted(note["comment"], "analyst comment", limit=4_000)
    doc.data["function"] = _hex(wanted)
    if function.get("kind") == "import":
        doc.p("An imported function: it has no code in this file.")
        return doc
    base = f"/api/samples/{ask.seg(sha)}/code/functions/{wanted}"
    graph = await ask.maybe(base)
    doc.h("Disassembly", 3)
    if graph and graph.get("blocks"):
        lines = []
        for block in graph["blocks"]:
            next_ = [_hex(block[k]) for k in ("jump", "fail") if block.get(k) is not None]
            lines.append(f"block {_hex(block.get('addr'))}" + (f" -> {', '.join(next_)}" if next_ else ""))
            lines.extend(f"  {_hex(o.get('addr'))}: {o.get('text')}" for o in block.get("ops") or [])
        doc.untrusted(_text("\n".join(lines), params), "disassembly", limit=20_000)
    else:
        doc.p("None kept.")
    doc.h("Decompiled", 3)
    try:
        code = await ask(f"{base}/decompiled")
    except ViewError as error:
        if error.status in (401, 429):
            raise
        doc.p("Not available: the function was not decompiled and the worker cannot do it now.")
    else:
        doc.untrusted(_text(code.get("code"), params), "decompiled code", limit=20_000)
        if code.get("truncated"):
            doc.p("The decompiled code was cut by the analysis.")
    return doc


@view(
    "sample.script",
    "The Script view of a Windows script: what it does with the line and ATT&CK of each behaviour, the script "
    "decoded, the decoding steps, the commands it starts and the payloads it carries. The id is the SHA-256.",
    of="sample",
    params=(
        Param("script", "integer", False, "Only the script with this number, in full"),
        Param("written", "boolean", False, "The text as written in the file instead of decoded", False),
    ),
    large=True,
)
async def sample_script(ask, sha256: str, params: dict[str, Any]) -> Doc:
    doc, found, _artifact = await _sample_head(ask, sha256, "Script")
    await _levels(ask, doc, [i.get("id") for i in found.get("incidents") or []])
    if not found.get("incidents"):
        doc.tlp("amber")
    script = (found.get("analysis") or {}).get("script")
    if not script:
        doc.p("This file is not a Windows script.")
        return doc
    counts = script.get("counts") or {}
    behaviours = script.get("behaviours") or []
    doc.kv(
        [
            ("Kind", script.get("label")),
            ("Obfuscated", bool(script.get("obfuscated"))),
            ("Severity", script.get("severity")),
            ("Behaviours by severity", [f"{k} {counts[k]}" for k in ("high", "medium", "info") if k in counts]),
            ("ATT&CK", [f"{t.get('id')} {t.get('name')}" for t in script.get("attack") or []]),
            ("Notes", script.get("notes")),
        ]
    )
    if script.get("attributes"):
        doc.h("What the file says of itself")
        doc.table(
            ["Name", "Value", "Line", "Hides", "Note"],
            [
                [a.get("name"), a.get("value"), a.get("line"), bool(a.get("hides")), a.get("note")]
                for a in script["attributes"]
            ],
            limit=40,
        )
    doc.h(f"Behaviours ({len(behaviours)})")
    doc.table(
        ["Severity", "Behaviour", "Script", "Line", "ATT&CK", "What the script says, decoded"],
        [
            [
                b.get("severity"),
                b.get("title"),
                b.get("script"),
                b.get("line"),
                b.get("attack"),
                _text(b.get("excerpt"), params),
            ]
            for b in behaviours
        ],
        limit=100,
    )
    scripts = script.get("scripts") or []
    wanted = params.get("script")
    chosen = scripts[:4] if wanted is None else [s for s in scripts if s.get("n") == wanted]
    if wanted is not None and not chosen:
        raise ViewError(404, "No script of this file has this number")
    doc.h(f"Scripts ({len(scripts)})")
    doc.table(
        ["Number", "Language", "Line in the file", "Lines", "From", "Inside script", "Behaviours", "Cut"],
        [
            [s.get(k) for k in ("n", "languageLabel", "line", "lines", "origin", "parent", "behaviours")]
            + [bool(s.get("truncated"))]
            for s in scripts
        ],
        limit=40,
    )
    for one in chosen:
        decoded = one.get("decoded") is not None and not params.get("written")
        doc.h(f"Script {one.get('n')}, {'decoded' if decoded else 'as written'}", 3)
        doc.untrusted(
            _text(one.get("decoded") if decoded else one.get("source"), params),
            "script text",
            limit=30_000 if wanted is not None else 6_000,
        )
    layers = script.get("layers") or []
    doc.h(f"How it was decoded ({len(layers)} steps)")
    doc.table(
        ["Script", "Line", "Technique", "Before", "After"],
        [
            [
                x.get("script"),
                x.get("line"),
                x.get("techniques"),
                _text(x.get("before"), params),
                _text(x.get("after"), params),
            ]
            for x in layers
        ],
        limit=30,
    )
    commands = script.get("commands") or []
    doc.h(f"Commands it starts ({len(commands)})")
    if not commands:
        doc.p("None.")
    for command in commands[:30]:
        flags = command.get("flags") or []
        doc.line(f"- **{cell(command.get('program'), 60)}**, line {cell(command.get('line'), 10)}: {cell(flags)}")
        doc.untrusted(_text(command.get("decoded") or command.get("text"), params), "command line", limit=2_000)
    if len(commands) > 30:
        doc.p(f"30 of {len(commands)} shown.")
    payloads = script.get("payloads") or []
    doc.h(f"Embedded payloads ({len(payloads)})")
    doc.table(
        ["SHA-256 (id)", "Type", "Line", "Encoding", "Size (bytes)", "Kept as"],
        [
            [p.get("sha256"), (p.get("type") or {}).get("label")]
            + [p.get(k) for k in ("line", "encoding", "size", "name")]
            for p in payloads
        ],
        limit=40,
    )
    for payload in payloads[:20]:
        doc.link("item", "sample", payload.get("sha256"), payload.get("name"))
    doc.data.update({"behaviours": len(behaviours), "payloads": [p.get("sha256") for p in payloads[:20]]})
    return doc


# --- captures --------------------------------------------------------------------------


@view(
    "incident.captures",
    "Network Analysis of an incident: its packet captures and isolated browser sessions with state, packets, "
    "submissions, beacons and objects. The id is the incident's uuid.",
    of="incident",
)
async def incident_captures(ask, incident_id: str, params: dict[str, Any]) -> Doc:
    doc, incident = await incident_head(ask, incident_id, "Network Analysis", "network")
    captures = (await ask(f"/api/incidents/{ask.seg(incident_id)}/captures")).get("captures") or []
    captures = sorted(captures, key=lambda c: (str(c.get("createdAt")), str(c.get("id"))))
    flags = incident.get("flags") or {}
    doc.h(f"Captures ({len(captures)})")
    doc.table(
        ["Name", "Kind", "State", "Packets", "Size (bytes)", "First packet (UTC)", "Last packet (UTC)"]
        + ["Submissions", "Held", "Beacons", "Objects", "Added (UTC)", "Flagged", "Id"],
        [
            [
                c.get("label") or c.get("fileName"),
                "isolated browser" if c.get("kind") == "browser" else "capture file",
                c.get("status"),
                c.get("packets"),
                c.get("size"),
                _at(c.get("first")),
                _at(c.get("last")),
                c.get("posts"),
                len(c.get("held") or []),
                len(c.get("beacons") or []),
                c.get("objects"),
                when(c.get("createdAt")),
                bool(flags.get(f"capture:{c.get('id')}")),
                c.get("id"),
            ]
            for c in captures
        ],
        limit=100,
    )
    for item in captures[:50]:
        doc.link("item", "capture", item.get("id"), item.get("label") or item.get("fileName"))
    doc.data["captures"] = [{"id": c.get("id"), "status": c.get("status")} for c in captures[:100]]
    return doc


@view(
    "capture",
    "One packet capture or isolated browser session: figures, submissions, beacons, DNS, TLS server names, HTTP "
    "requests, hosts, protocols, Wireshark's expert counts, objects (names and hashes) and a session's request "
    "log. The id is the capture's id.",
    of="capture",
    large=True,
)
async def capture(ask, capture_id: str, params: dict[str, Any]) -> Doc:
    found = await ask(f"/api/captures/{ask.seg(capture_id)}")
    summary = found.get("summary") or {}
    meta = found.get("meta") or {}
    browser = found.get("kind") == "browser"
    doc = Doc(title=f"Capture {found.get('label') or found.get('fileName')}", web_url=f"/artifacts/pcap-{capture_id}")
    doc.line("# Network capture").line()
    source = meta.get("source") or {}
    doc.kv(
        [
            ("Id", found.get("id")),
            ("File name", found.get("fileName")),
            ("Label", found.get("label")),
            ("Kind", "isolated browser session (packets reconstructed)" if browser else "capture file"),
            ("State", found.get("status")),
            ("SHA-256", found.get("sha256")),
            ("Size (bytes)", found.get("size")),
            ("Packets", found.get("packets")),
            ("First packet (UTC)", _at(found.get("first"))),
            ("Last packet (UTC)", _at(found.get("last"))),
            ("Address visited", _address(source.get("url"), params)),
            ("Decrypted with TLS keys", found.get("keylog") or None),
            ("Added (UTC)", _date(found.get("createdAt"))),
            ("Added by", found.get("createdBy")),
        ]
    )
    if found.get("status") in ("indexing", "live"):
        doc.p("Not analysed yet: the capture is still being read or its session is open.")
    if found.get("error"):
        doc.untrusted(found["error"], "analysis error", limit=1_000)

    posts = [{**h, "held": True} for h in found.get("held") or []] + (summary.get("posts") or [])
    doc.h(f"Submissions: POST, PUT, PATCH ({len(posts)})")
    doc.table(
        ["Method", "URL", "Held by Nik"],
        [[p.get("method"), _address(p.get("url"), params), bool(p.get("held"))] for p in posts],
        limit=60,
    )
    beacons = summary.get("beacons") or []
    doc.h(f"Periodic connections, beacons ({len(beacons)})")
    doc.table(
        ["Source", "Destination", "Port", "Connections", "Every (s)", "Jitter (fraction)", "First (UTC)"],
        [
            [
                _address(b.get("source"), params),
                _address(b.get("destination"), params),
                b.get("port"),
                b.get("count"),
                b.get("interval"),
                b.get("jitter"),
                _at(b.get("first"), 1),
            ]
            for b in beacons
        ],
        limit=40,
    )
    dns = summary.get("dns") or []
    doc.h(f"DNS names ({len(dns)})")
    doc.table(
        ["Name", "Answers"],
        [[_address(d.get("name"), params), _addresses(d.get("answers"), params)] for d in dns],
        limit=80,
    )
    names = summary.get("tlsServerNames") or []
    doc.h(f"TLS server names ({len(names)})")
    doc.table(["Name", "Count"], [[_address(t.get("name"), params), t.get("count")] for t in names], limit=80)
    http = summary.get("http") or []
    doc.h(f"HTTP requests ({len(http)})")
    doc.table(
        ["Method", "URL", "Count"],
        [[h.get("method"), _address(h.get("url"), params), h.get("count")] for h in http],
        limit=80,
    )
    hosts = summary.get("hosts") or []
    doc.h(f"Hosts by bytes ({len(hosts)})")
    doc.table(
        ["Address", "Public", "Packets", "Bytes"],
        [[_address(h.get("address"), params), h.get("public"), h.get("packets"), h.get("bytes")] for h in hosts],
        limit=60,
    )
    protocols = summary.get("protocols") or []
    doc.h(f"Protocols ({len(protocols)})")
    doc.table(["Protocol", "Packets"], [[p.get("name"), p.get("packets")] for p in protocols], limit=40)
    expert = summary.get("expert") or {}
    doc.h("Expert Info")
    doc.table(["Severity", "Count"], [[k, v] for k, v in sorted(expert.items())])
    objects = summary.get("objects") or []
    doc.h(f"Objects that can be exported ({len(objects)})")
    doc.table(
        ["Packet", "Protocol", "Name", "Host", "Type", "Size (bytes)", "SHA-256"],
        [
            [
                o.get("frame"),
                str(o.get("tap") or "").replace("eo:", ""),
                o.get("name"),
                _address(o.get("host"), params),
                o.get("type"),
                o.get("size"),
                o.get("sha256"),
            ]
            for o in objects
        ],
        limit=80,
    )
    if browser:
        log = await ask.maybe(f"/api/captures/{ask.seg(capture_id)}/requests")
        _requests(doc, (log or {}).get("entries") or [], params)
    incident = found.get("incidentId")
    await _holders(ask, doc, await _named(ask, [incident] if incident else []))
    doc.link("artifact", "artifact", f"pcap-{capture_id}")
    doc.data.update(
        {
            "id": found.get("id"),
            "status": found.get("status"),
            "sha256": found.get("sha256"),
            "packets": found.get("packets"),
            "objects": [o.get("sha256") for o in objects[:30] if o.get("sha256")],
        }
    )
    return doc


async def _named(ask, ids: list[str]) -> list[dict[str, Any]]:
    """The incidents with these ids and their names, for a route that gives only the id."""
    out = []
    for item in ids:
        incident = await ask.maybe(f"/api/incidents/{ask.seg(item)}")
        out.append({"id": item, "name": (incident or {}).get("name")})
    return out


def _requests(doc: Doc, entries: list[dict[str, Any]], params: dict[str, Any]) -> None:
    """The request log of an isolated browser: no header and no body, which may hold what was typed."""
    doc.h(f"Request log ({len(entries)})")
    doc.table(
        ["#", "Started (UTC)", "Method", "URL", "Resource", "State", "Status", "MIME type", "Server IP", "Bytes"],
        [
            [
                e.get("id"),
                _at(e.get("startedAt")),
                e.get("method"),
                _address(e.get("url"), params),
                e.get("resourceType"),
                f"{e.get('state')}: {e['reason']}" if e.get("reason") else e.get("state"),
                (e.get("response") or {}).get("status"),
                (e.get("response") or {}).get("mimeType"),
                _address((e.get("response") or {}).get("serverIp"), params),
                (e.get("response") or {}).get("bodySize"),
            ]
            for e in entries
        ],
        limit=100,
    )


# --- addresses visited -----------------------------------------------------------------


@view(
    "incident.url-scans",
    "URL Analysis of an incident: the addresses the isolated browser visited, with state, verdict and score. "
    "The id is the incident's uuid.",
    of="incident",
)
async def incident_url_scans(ask, incident_id: str, params: dict[str, Any]) -> Doc:
    doc, incident = await incident_head(ask, incident_id, "URL Analysis", "urls")
    scans = _refs(incident, "urls", "scans")
    flags = incident.get("flags") or {}
    doc.h(f"Addresses ({len(scans)})")
    doc.table(
        ["URL", "State", "Verdict", "Score (of 100)", "Scanned (UTC)", "Flagged", "Id"],
        [
            [
                _address(s.get("url"), params),
                s.get("status"),
                s.get("verdict"),
                s.get("score"),
                when(_date(s.get("scannedAt"))),
                bool(flags.get(f"url:{s.get('id')}")),
                s.get("id"),
            ]
            for s in scans
        ],
        limit=100,
    )
    for item in scans[:50]:
        doc.link("item", "url-scan", item.get("id"), _address(item.get("url"), params))
    doc.data["scans"] = [{"id": s.get("id"), "verdict": s.get("verdict")} for s in scans[:100]]
    return doc


@view(
    "url-scan",
    "The visit of one URL by the isolated browser: verdict and reasons, final address and redirects, page title, "
    "forms, requests, scripts (`script` gives the code of one) and indicators. The id is the scan's id.",
    of="scan",
    params=(Param("script", "integer", False, "The number of one script of the page, to read its code"),),
    large=True,
)
async def url_scan(ask, scan_id: str, params: dict[str, Any]) -> Doc:
    found = await ask(f"/api/urls/{ask.seg(scan_id)}")
    result = found.get("result") or {}
    certificate = result.get("certificate") or {}
    doc = Doc(title=f"URL scan of {found.get('host')}", web_url=f"/artifacts/url-{scan_id}")
    doc.line("# URL analysis").line()
    doc.kv(
        [
            ("Id", found.get("id")),
            ("URL", _address(found.get("url"), params)),
            ("State", found.get("status")),
            ("Verdict", found.get("verdict")),
            ("Score (of 100)", found.get("score")),
            ("Scanned (UTC)", _date(found.get("scannedAt"))),
            ("Added by", found.get("createdBy")),
            ("Final URL", _address(result.get("finalUrl"), params)),
            ("Page title", _text(result.get("title"), params)),
            ("Server IP", _address(result.get("serverIp"), params)),
            ("Certificate issuer", certificate.get("issuer")),
            ("Certificate issued (UTC)", _at(certificate.get("validFrom"), 1)),
            ("Requests", result.get("requests")),
            ("Requests held", result.get("held")),
            ("Requests refused", result.get("blocked")),
            ("Screenshot", "there is one (not part of this view)" if result.get("screenshot") else None),
        ]
    )
    if found.get("status") in _PENDING:
        doc.p("Not analysed yet: the visit is queued or running.")
    if found.get("error"):
        doc.untrusted(found["error"], "scan error", limit=1_000)
    if found.get("captureId"):
        doc.link("detail", "capture", found["captureId"], "The capture of the visit")

    findings = result.get("findings") or []
    doc.h(f"Why this verdict ({len(findings)})")
    doc.table(
        ["Points", "Severity", "Finding"],
        [[f.get("points"), f.get("severity"), _text(f.get("text"), params)] for f in findings],
        limit=60,
    )
    chain = result.get("chain") or []
    doc.h(f"How the browser got there ({len(chain)} navigations)")
    doc.table(
        ["Status", "URL", "Server IP"],
        [
            [s.get("status") or s.get("state"), _address(s.get("url"), params), _address(s.get("serverIp"), params)]
            for s in chain
        ],
        limit=40,
    )
    forms = result.get("forms") or []
    doc.h(f"Forms on the page ({len(forms)})")
    doc.table(
        ["Method", "Action", "Asks for a password", "Fields"],
        [[f.get("method"), _address(f.get("action"), params), bool(f.get("password")), f.get("inputs")] for f in forms],
        limit=30,
    )
    if result.get("events"):
        doc.h("Events of the browser")
        doc.table(
            ["Kind", "Text"],
            [[e.get("kind"), _text(e.get("text"), params)] for e in result["events"]],
            limit=30,
        )
    if found.get("captureId"):
        log = await ask.maybe(f"/api/captures/{ask.seg(found['captureId'])}/requests")
        _requests(doc, (log or {}).get("entries") or [], params)

    scripts = result.get("scripts") or []
    doc.h(f"Scripts ({len(scripts)})")
    doc.table(
        [
            "Number",
            "Where",
            "Size (bytes)",
            "Third party",
            "Obfuscated (%)",
            "Library",
            "Severity",
            "Findings",
            "SHA-256",
        ],
        [
            [
                index,
                _address(s.get("url"), params) if s.get("url") else s.get("name") or "in the page",
                s.get("size"),
                bool(s.get("thirdParty")),
                s.get("obfuscation"),
                s.get("library"),
                s.get("severity"),
                len(s.get("findings") or []),
                s.get("sha256"),
            ]
            for index, s in enumerate(scripts)
        ],
        limit=60,
    )
    flagged = [(index, s) for index, s in enumerate(scripts) if s.get("findings")]
    if flagged:
        doc.h("What the scripts were found to do", 3)
        doc.table(
            ["Script", "Severity", "Signature", "What", "Line", "Excerpt"],
            [
                [index, f.get("severity"), f.get("id"), f.get("title"), f.get("line"), _text(f.get("excerpt"), params)]
                for index, s in flagged
                for f in s["findings"]
            ],
            limit=60,
        )
    iocs = sorted({(str(i.get("type")), str(i.get("value"))) for s in scripts for i in s.get("iocs") or []})
    doc.h(f"Indicators in the scripts ({len(iocs)})")
    doc.table(["Type", "Value"], [[kind, address(value, params)] for kind, value in iocs], limit=100)
    wanted = params.get("script")
    if wanted is not None:
        if not 0 <= wanted < len(scripts):
            raise ViewError(404, "No such script in this scan")
        one = await ask(f"/api/urls/{ask.seg(scan_id)}/scripts/{wanted}")
        doc.h(f"Code of script {wanted}")
        if one.get("code"):
            doc.untrusted(_text(one["code"], params), "page script", limit=30_000)
        else:
            doc.p("None kept.")
    await _holders(ask, doc, found.get("incidents") or [])
    doc.link("artifact", "artifact", f"url-{scan_id}")
    doc.data.update(
        {
            "id": found.get("id"),
            "url": found.get("url"),
            "finalUrl": result.get("finalUrl"),
            "status": found.get("status"),
            "verdict": found.get("verdict"),
            "score": found.get("score"),
        }
    )
    return doc


# --- the artifact registry -------------------------------------------------------------


@view(
    "artifacts",
    "The artifact registry: everything analysed (files, e-mails, captures, URLs, mailboxes, host evidence files), "
    "newest first, with verdict, tags, expiry and incidents. Filters: `q`, `kind`, `tag`, `mine`, `linked`.",
    params=(
        Param("q", "string", False, "A query: `kind:mail verdict:phishing created:>=now-7d`; plain words match"),
        Param("kind", "string", False, "file, mail, pcap, url, mailbox or hostfile"),
        Param("tag", "string", False, "Only the artifacts with this tag"),
        Param("mine", "boolean", False, "Only those the caller added", False),
        Param("linked", "boolean", False, "true: linked to an incident; false: on their own"),
        Param("limit", "integer", False, "How many (1 to 200)", 50),
        Param("offset", "integer", False, "How many to pass over", 0),
    ),
    large=True,
)
async def artifacts(ask, params: dict[str, Any]) -> Doc:
    offset, limit = _span(params, 50, 200)
    found = await ask(
        "/api/artifacts",
        q=params.get("q"),
        kind=params.get("kind"),
        tag=params.get("tag"),
        mine=params.get("mine"),
        linked=params.get("linked"),
        limit=limit,
        offset=offset,
    )
    rows = found.get("artifacts") or []
    doc = Doc(title="Artifacts", web_url="/artifacts")
    doc.line("# Artifacts").line()
    doc.kv(
        [
            ("Query", params.get("q")),
            ("Kind", params.get("kind")),
            ("Tag", params.get("tag")),
            ("Matching in all", found.get("total")),
            ("By kind", [f"{k} {v}" for k, v in (found.get("counts") or {}).items()]),
        ]
    )
    doc.h(f"Artifacts ({len(rows)} shown from {offset + 1})")
    doc.table(
        ["Name", "Kind", "Verdict", "Score", "Detail", "Size (bytes)", "Tags", "Added (UTC)", "By", "Expires"]
        + ["Incidents", "Id"],
        [
            [
                _text(r.get("name"), params),
                r.get("kind"),
                r.get("verdict"),
                r.get("score"),
                _text(r.get("detail"), params),
                r.get("size"),
                r.get("tags"),
                when(r.get("createdAt")),
                r.get("createdBy"),
                r.get("expiresAt"),
                [i.get("name") for i in r.get("incidents") or []],
                r.get("id"),
            ]
            for r in rows
        ],
        limit=limit,
    )
    for r in rows[:50]:
        doc.link("item", "artifact", r.get("id"), r.get("name"))
    await _levels(ask, doc, [i.get("id") for r in rows for i in r.get("incidents") or []])
    if any(not r.get("incidents") for r in rows):
        doc.tlp("amber")
    doc.data.update({"artifacts": [r.get("id") for r in rows], "total": found.get("total")})
    return doc


async def _mailbox(ask, doc: Doc, mailbox_id: str, params: dict[str, Any]) -> None:
    box = await ask.maybe(f"/api/mailboxes/{ask.seg(mailbox_id)}")
    if not box:
        return
    doc.h("Mailbox")
    doc.kv(
        [
            ("File name", box.get("fileName")),
            ("Format", box.get("format")),
            ("State", box.get("status")),
            ("Messages", box.get("total")),
            ("Conversations", box.get("threads")),
            ("First message (UTC)", _at(box.get("from"))),
            ("Last message (UTC)", _at(box.get("to"))),
            ("Imported as e-mails", box.get("imported")),
            ("Verdicts of those imported", [f"{k} {v}" for k, v in sorted((box.get("verdicts") or {}).items())]),
        ]
    )
    page = await ask(f"/api/mailboxes/{ask.seg(mailbox_id)}/messages", scope="all", limit=100)
    messages = page.get("messages") or []
    doc.h(f"Messages, newest first ({page.get('total')})", 3)
    doc.table(
        ["Seq", "Date (UTC)", "From", "To", "Subject", "Conversation", "Verdict", "Imported as"],
        [
            [
                m.get("seq"),
                _at(m.get("date")),
                _text(m.get("sender"), params),
                _text(m.get("recipients"), params),
                _text(m.get("subject"), params),
                m.get("thread"),
                m.get("verdict"),
                m.get("artifactId"),
            ]
            for m in messages
        ],
        limit=100,
        total=page.get("total"),
    )


@view(
    "artifact",
    "One artifact: facts, verdict, tags, expiry, the incidents it is linked to, what it was taken out of and what "
    "was taken out of it, its playbook runs and a link to its analysis. The id is the artifact's id (file-…).",
    of="artifact",
    large=True,
)
async def artifact(ask, artifact_id: str, params: dict[str, Any]) -> Doc:
    found = await ask(f"/api/artifacts/{ask.seg(artifact_id)}")
    doc = Doc(title=f"Artifact {found.get('name')}", web_url=f"/artifacts/{found.get('id')}")
    doc.line("# Artifact").line()
    indicator = found.get("indicator") or {}
    doc.kv(
        [
            ("Id", found.get("id")),
            ("Name", _text(found.get("name"), params)),
            ("Kind", found.get("kind")),
            ("Reference (SHA-256 or id)", found.get("ref")),
            ("Verdict", found.get("verdict")),
            ("Score", found.get("score")),
            ("Detail", _text(found.get("detail"), params)),
            ("Size (bytes)", found.get("size")),
            ("Added (UTC)", _date(found.get("createdAt"))),
            ("Added by", found.get("createdBy")),
            ("Tags", found.get("tags")),
            ("Expires", found.get("expiresAt") or "never"),
            ("Note on the expiry", found.get("expiryNote")),
            ("Can also be analysed as", found.get("analyseAs")),
            ("As an indicator, type", indicator.get("type")),
            ("As an indicator, value", _address(indicator.get("value"), params)),
        ]
    )
    kind = _ANALYSIS_VIEW.get(str(found.get("kind")))
    if kind:
        doc.link("analysis", kind, found.get("ref"), "The analysis")
    for side, title in (("parents", "Taken out of"), ("children", "Taken out of it")):
        related = sorted(found.get(side) or [], key=lambda r: (str(r.get("relation")), str(r.get("id"))))
        doc.h(f"{title} ({len(related)})")
        doc.table(
            ["Relation", "Name", "Kind", "Verdict", "Id"],
            [
                [r.get("relation"), _text(r.get("name"), params), r.get("kind"), r.get("verdict"), r.get("id")]
                for r in related
            ],
            limit=100,
        )
        for item in related[:25]:
            doc.link(side[:-1] if side == "parents" else "child", "artifact", item.get("id"), item.get("name"))
    runs = await ask.maybe("/api/automation/runs", artifact=artifact_id, limit=10)
    doc.h("Playbook runs on it")
    if runs is None:
        doc.p("Not visible to this caller.")
    else:
        doc.table(
            ["Playbook", "State", "Started (UTC)", "By", "Run id"],
            [
                [r.get("playbook"), r.get("status"), when(r.get("startedAt")), r.get("startedBy"), r.get("id")]
                for r in runs.get("runs") or []
            ],
            total=runs.get("total"),
        )
    if found.get("kind") == "mailbox":
        await _mailbox(ask, doc, str(found.get("ref")), params)
    await _holders(ask, doc, found.get("incidents") or [])
    doc.data.update(
        {
            "id": found.get("id"),
            "kind": found.get("kind"),
            "ref": found.get("ref"),
            "verdict": found.get("verdict"),
        }
    )
    return doc


# --- the indicator library -------------------------------------------------------------


def _quoted(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


async def _list_levels(ask, doc: Doc, rows: list[dict[str, Any]]) -> None:
    """An indicator on a list has the list's level too, which the rows of the library do not state."""
    ids = sorted({str(x.get("id")) for r in rows for x in r.get("lists") or []})
    if len(ids) > 10:
        doc.tlp("red")
        return
    for item in ids:
        await ask.maybe(f"/api/iocs/lists/{ask.seg(item)}")


async def _incident_levels_of(ask, doc: Doc, rows: list[dict[str, Any]]) -> None:
    """The rows of the library do not say which incidents an indicator is in, nor their level."""
    inside = [r for r in rows if r.get("incidents")]
    if len(inside) <= 20:
        ids: list[str] = []
        for row in inside:
            seen = await ask("/api/iocs/lookup", type=row.get("type"), value=row.get("value"))
            ids.extend(i.get("id") for i in seen.get("incidents") or [])
        await _levels(ask, doc, ids)
        return
    # Too many to look up one by one: no higher than the strictest level any incident has.
    for level in ("red", '"amber+strict"'):
        found = await ask("/api/incidents", view="summary", archived="include", limit=1, q=f"tlp:{level}")
        if found.get("incidents"):
            doc.tlp(level.strip('"'))
            return
    doc.tlp("amber")


@view(
    "indicators",
    "The Indicators page: every indicator Nik knows (or one list's), with type, value, verdict, score, TLP, tags, "
    "lists, incidents and when first seen and last checked. Filters as on the page.",
    params=(
        Param("q", "string", False, "A query: `verdict:>=suspicious type:ip -tag:test`; plain words match"),
        Param("type", "string", False, "ip, domain, url, email, md5, sha1 or sha256"),
        Param("verdict", "string", False, "malicious, suspicious, harmless, unknown, none or flagged"),
        Param("origin", "string", False, "incident, manual, import, artifact or added"),
        Param("analysis", "string", False, "done or none"),
        Param("list", "string", False, "The id of a list (see `indicator-lists`)"),
        Param("expired", "boolean", False, "Only expired ones, or only the others"),
        Param("sort", "string", False, "type, value, verdict, score, incidents, origin or checked"),
        Param("dir", "string", False, "asc or desc", "asc"),
        Param("limit", "integer", False, "How many (1 to 500)", 100),
        Param("offset", "integer", False, "How many to pass over", 0),
    ),
    large=True,
)
async def indicators(ask, params: dict[str, Any]) -> Doc:
    offset, limit = _span(params, 100, 500)
    filters = {k: params.get(k) for k in ("q", "type", "verdict", "origin", "analysis", "list", "expired", "sort")}
    found = await ask("/api/iocs", **filters, dir=params.get("dir") or "asc", limit=limit, offset=offset)
    rows = found.get("iocs") or []
    doc = Doc(title="Indicators", web_url="/indicators")
    doc.line("# Indicators").line()
    counts = found.get("counts") or {}
    doc.kv(
        [
            ("Query", params.get("q")),
            ("Matching in all", found.get("total")),
            ("Whole library", [f"{k} {v}" for k, v in counts.items()]),
            ("Alerts not seen", found.get("alerts")),
        ]
    )
    if params.get("list"):
        target = await ask(f"/api/iocs/lists/{ask.seg(params['list'])}")
        history = await ask(f"/api/iocs/lists/{ask.seg(params['list'])}/history")
        doc.h(f"List: {target.get('name')}")
        doc.kv(
            [
                ("Id", target.get("id")),
                ("Description", target.get("description")),
                ("TLP", target.get("tlp")),
                ("Watched", bool(target.get("watch"))),
                ("Indicators", target.get("count")),
                ("Last check (UTC)", (history.get("last") or {}).get("checkedAt")),
                ("What it changed", (history.get("last") or {}).get("text")),
            ]
        )
        if history.get("changes"):
            doc.table(
                ["Type", "Value", "Was", "Now"],
                [
                    [c.get("type"), address(c.get("value"), params), c.get("old"), c.get("new")]
                    for c in history["changes"]
                ],
                limit=50,
            )
        if history.get("history"):
            doc.table(
                ["Checked (UTC)", "Indicators", "Changed", "Verdicts"],
                [
                    [h.get("checkedAt"), h.get("total"), h.get("changed"), h.get("byVerdict")]
                    for h in history["history"]
                ],
                limit=20,
            )
    checks = (await ask("/api/iocs/checks")).get("checks") or []
    going = [c for c in checks if c.get("status") in ("running", "waiting", "queued")]
    if going:
        doc.h(f"Checks still going ({len(going)})")
        doc.table(
            ["Check of", "State", "Done", "Of"],
            [[c.get("label"), c.get("status"), c.get("done"), c.get("total")] for c in going],
        )
    doc.h(f"Indicators ({len(rows)} shown from {offset + 1})")
    doc.table(
        ["Type", "Value", "Verdict", "Score", "TLP", "Tags", "Lists", "Incidents", "Origin", "First seen (UTC)"]
        + ["Checked (UTC)", "Expires", "Expired", "Allowlisted", "Note"],
        [
            [
                r.get("type"),
                address(r.get("value"), params),
                r.get("verdict") or "not checked",
                r.get("score"),
                r.get("tlp"),
                r.get("tags"),
                [x.get("name") for x in r.get("lists") or []],
                r.get("incidents"),
                r.get("origin"),
                r.get("firstSeen"),
                r.get("checkedAt"),
                r.get("expires"),
                bool(r.get("expired")) or None,
                bool(r.get("allowlisted")) or None,
                _text(r.get("note"), params),
            ]
            for r in rows
        ],
        limit=limit,
    )
    await _incident_levels_of(ask, doc, rows)
    await _list_levels(ask, doc, rows)
    if any(not r.get("incidents") and not r.get("tlp") for r in rows):
        doc.tlp("amber")
    doc.data.update({"total": found.get("total"), "values": [r.get("value") for r in rows[:100]]})
    return doc


@view(
    "indicator",
    "One indicator, named by `type` and `value`: what the library holds, each source's answer with its earlier "
    "verdicts, what Nik saw analysing it, the incidents and artifacts it is in and the lists it is on.",
    params=(
        Param("type", "string", True, "ip, domain, url, email, md5, sha1 or sha256"),
        Param("value", "string", True, "The indicator as it is, not defanged"),
    ),
    large=True,
)
async def indicator(ask, params: dict[str, Any]) -> Doc:
    kind = params["type"]
    seen = await ask("/api/iocs/lookup", type=kind, value=params["value"])
    value = seen.get("value") or params["value"]
    library = await ask("/api/iocs", type=kind, q=f"value:{_quoted(value)}", limit=1000)
    row = next((r for r in library.get("iocs") or [] if r.get("value") == value), None)
    # E-mail addresses are never sent to a source, and the route takes no such type.
    intel = await ask("/api/enrichment", type=kind, value=value) if kind != "email" else {}
    results = intel.get("results") or []
    incidents = seen.get("incidents") or []
    artifacts_alone = seen.get("artifacts") or []
    if row is None and not incidents and not artifacts_alone and not results:
        raise ViewError(404, "Indicator not found")
    row = row or {}
    doc = Doc(title=f"Indicator {kind} {address(value, params)}", web_url="/indicators")
    doc.line("# Indicator").line()
    summary = intel.get("summary") or {}
    held = intel.get("held") or {}
    doc.kv(
        [
            ("Type", kind),
            ("Value", address(value, params)),
            ("TLP", row.get("tlp")),
            ("Reputation", summary.get("verdict") or "not checked"),
            ("Score (of 100)", summary.get("score")),
            ("Sources by verdict", [f"{k} {v}" for k, v in (summary.get("counts") or {}).items()]),
            ("Allowlisted", bool(seen.get("allowlisted"))),
            ("Never sent outside because", intel.get("blocked")),
            ("Held by the data guard", held.get("reason") or held.get("classes")),
            ("Tags", row.get("tags")),
            ("Origin", row.get("origin")),
            ("First seen (UTC)", row.get("firstSeen")),
            ("Last checked (UTC)", row.get("checkedAt")),
            ("Added by", row.get("addedBy")),
            ("Expires", row.get("expires")),
            ("Sources not asked", [s.get("label") for s in intel.get("notAsked") or []]),
            ("Sources installed and off", [s.get("label") for s in intel.get("off") or []]),
        ]
    )
    if row.get("note"):
        doc.line("Note:").untrusted(_text(row["note"], params), "indicator note", limit=2_000)
    lists = sorted(row.get("lists") or [], key=lambda x: str(x.get("name")))
    doc.h(f"Lists it is on ({len(lists)})")
    doc.table(["List", "Id"], [[x.get("name"), x.get("id")] for x in lists], limit=50)

    doc.h(f"What the sources say ({len(results)})")
    if not results:
        doc.p("No source has answered about this value.")
    for result in results:
        doc.h(result.get("label") or result.get("provider"), 3)
        doc.kv(
            [
                ("State", result.get("status")),
                ("Verdict", result.get("verdict")),
                ("Weight", result.get("weight")),
                ("Summary", _text(result.get("summary"), params)),
                ("Link", _address(result.get("link"), params)),
                ("Checked (UTC)", result.get("checkedAt")),
                ("Past its retention", result.get("expired") or None),
                ("Error", _text(result.get("error"), params)),
            ]
        )
        details = {k: v for k, v in (result.get("data") or {}).items() if not k.startswith("_")}
        if details:
            doc.untrusted(details, "answer of a source", limit=3_000)
        history = result.get("history") or []
        if history:
            doc.table(
                ["Earlier check (UTC)", "Verdict", "Summary"],
                [[h.get("checkedAt"), h.get("verdict"), _text(h.get("summary"), params)] for h in history],
                limit=10,
            )

    analysis = intel.get("analysis") or {}
    analysed = analysis.get("artifacts") or []
    doc.h(f"What Nik saw analysing it ({len(analysed)})")
    doc.table(
        ["Name", "Kind", "Verdict", "Score", "Detail", "Findings", "Artifact id"],
        [
            [
                _text(a.get("name"), params),
                a.get("kind"),
                a.get("verdict"),
                a.get("score"),
                _text(a.get("detail"), params),
                [_text(f, params) for f in a.get("findings") or []],
                a.get("id"),
            ]
            for a in analysed
        ],
    )
    for item in [*analysed, *artifacts_alone][:20]:
        doc.link("artifact", "artifact", item.get("id"), item.get("name"))
    doc.h(f"On its own, in no incident ({len(artifacts_alone)})")
    doc.table(
        ["Name", "Kind", "Artifact id"],
        [[_text(a.get("name"), params), a.get("kind"), a.get("id")] for a in artifacts_alone],
        limit=30,
    )
    doc.h(f"Incidents it is in ({len(incidents)})")
    doc.table(
        ["Incident", "Host", "Times seen", "First seen (UTC)", "Last seen (UTC)", "Sources", "Id"],
        [
            [
                i.get("name"),
                i.get("host"),
                i.get("count"),
                _date(i.get("firstSeen")),
                _date(i.get("lastSeen")),
                [_text(s, params) for s in i.get("sources") or []],
                i.get("id"),
            ]
            for i in incidents
        ],
        limit=60,
    )
    for item in incidents[:30]:
        doc.link("incident", "incident.summary", item.get("id"), item.get("name"))
    await _levels(ask, doc, [i.get("id") for i in incidents])
    await _list_levels(ask, doc, [row])
    if not incidents and not row.get("tlp"):
        doc.tlp("amber")
    doc.data.update(
        {
            "type": kind,
            "value": value,
            "verdict": summary.get("verdict"),
            "score": summary.get("score"),
            "tlp": row.get("tlp"),
            "incidents": [i.get("id") for i in incidents[:30]],
        }
    )
    return doc


@view(
    "indicator-lists",
    "The lists of indicators with their counts, TLP and whether they are watched, and the alerts: incidents that "
    "came to hold an indicator of a watched list.",
)
async def indicator_lists(ask, params: dict[str, Any]) -> Doc:
    lists = (await ask("/api/iocs/lists")).get("lists") or []
    alerts = (await ask("/api/iocs/alerts")).get("alerts") or []
    doc = Doc(title="Indicator lists", web_url="/indicators")
    doc.line("# Indicator lists").line()
    doc.h(f"Lists ({len(lists)})")
    doc.table(
        ["Name", "Description", "TLP", "Watched", "Indicators", "Changed (UTC)", "Made by", "Id"],
        [
            [
                x.get("name"),
                x.get("description"),
                x.get("tlp"),
                bool(x.get("watch")),
                x.get("count"),
                when(x.get("updatedAt")),
                x.get("createdBy"),
                x.get("id"),
            ]
            for x in lists
        ],
        limit=200,
    )
    shown = alerts[:50]
    doc.h(f"Alerts ({len(alerts)})")
    doc.table(
        ["At (UTC)", "Seen", "Type", "Value", "List", "Incident", "Incident id"],
        [
            [
                when(a.get("at")),
                bool(a.get("seen")),
                a.get("type"),
                address(a.get("value"), params),
                (a.get("list") or {}).get("name"),
                (a.get("incident") or {}).get("name"),
                (a.get("incident") or {}).get("id"),
            ]
            for a in shown
        ],
        limit=50,
        total=len(alerts),
    )
    for item in shown[:20]:
        incident = item.get("incident") or {}
        doc.link("incident", "incident.summary", incident.get("id"), incident.get("name"))
    await _levels(ask, doc, [(a.get("incident") or {}).get("id") for a in shown])
    # An indicator of an alert may be classified above its list and its incident.
    values = sorted({str(a.get("value")) for a in shown})
    if values:
        query = " or ".join(f"value:{_quoted(v)}" for v in values)
        if len(query) <= 2000:
            await ask("/api/iocs", q=query, limit=1000)
        else:
            doc.tlp("red")
    doc.data.update({"lists": [x.get("id") for x in lists[:100]], "alerts": len(alerts)})
    return doc
