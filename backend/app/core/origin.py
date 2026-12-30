"""On whose behalf the current thread is making changes.

A bulk job changes many items one after the other, each through the code a
single change goes through. That code does not know it is part of a job, and
does not have to: the job says so here, and the two places that write down
what happened read it. The audit log ends the entry of each change with the
job (``core/audit.py``), which is what links the entries of a job together;
the outbox of the playbooks marks each event (``automation/triggers.py``), so
a playbook can tell a change made alone from one of a thousand.
"""

from __future__ import annotations

from contextvars import ContextVar
from urllib.parse import unquote

# The id of the bulk job whose item is being worked on, if any.
bulk: ContextVar[str | None] = ContextVar("nik_bulk_job", default=None)


def bulk_mark() -> str:
    """What an audit entry of a change made by a bulk job ends with ("" outside one)."""
    job = bulk.get()
    return f" · bulk {job[:8]}" if job else ""


# --- a call made on behalf of a session of MAGI --------------------------------------------------

# What MAGI says of a call it makes with its API key: the session and the run it belongs to, the
# person who asked and, for a change, the person who approved it. It is what the caller says, so
# it is written down and never believed: what the call may do is decided by the key alone.
MAGI_HEADERS = {
    "session": "x-magi-session",
    "run": "x-magi-run",
    "for": "x-magi-on-behalf-of",
    "approved by": "x-magi-approved-by",
}
_MAGI_MAX = 120

magi: ContextVar[dict[str, str] | None] = ContextVar("nik_magi_call", default=None)


def magi_of(headers) -> dict[str, str] | None:
    """What the ``X-MAGI-*`` headers of a request say, cleaned; None when there is none."""
    said: dict[str, str] = {}
    for name, header in MAGI_HEADERS.items():
        value = headers.get(header)
        if value:
            # MAGI percent-encodes these as UTF-8, so that a name with accents travels in a header. Decoded
            # first, then cleaned: one line of printable characters, no separator of the audit entry in it.
            decoded = unquote(str(value), errors="replace")
            text = "".join(ch for ch in decoded if ch.isprintable() and ch != "·").strip()
            if text:
                said[name] = text[:_MAGI_MAX]
    return said or None


def magi_mark() -> str:
    """What an audit entry of a change asked through MAGI ends with ("" for any other)."""
    said = magi.get()
    if not said:
        return ""
    return " · MAGI " + ", ".join(f"{name} {said[name]}" for name in MAGI_HEADERS if name in said)
