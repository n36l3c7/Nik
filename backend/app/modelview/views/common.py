"""What the views share: the head of a view of an incident, times, addresses."""

from __future__ import annotations

from typing import Any

from .. import Doc, cell, defang

# The tabs of an incident, as views: (the end of the kind, what the link is called).
INCIDENT_VIEWS: list[tuple[str, str]] = [("summary", "Summary and facts")]


def number(value: Any) -> str:
    """The number people call an incident by: ``#00061``."""
    return f"#{int(value):05d}" if isinstance(value, int) and not isinstance(value, bool) else "—"


def when(value: Any) -> str:
    """A time as the API gives it (ISO 8601, UTC), or a dash."""
    return cell(value, 40) if value else "—"


def address(value: Any, params: dict[str, Any]) -> str:
    """An indicator as it is, or defanged when the caller asked (``defang=true``)."""
    return defang(value) if params.get("defang") else str(value)


def of_incident(incident: dict[str, Any]) -> str:
    return f"{number(incident.get('number'))} {incident.get('name') or '(no name)'}"


async def incident_head(ask, incident_id: str, what: str, tab: str = "") -> tuple[Doc, dict[str, Any]]:
    """The incident a view is about and the start of its document: the title, the address of the
    screen, when it last changed, and links to its other views. Asking for the incident is also
    what makes the view state the incident's TLP, and refuses a caller who may not read it."""
    incident = await ask(f"/api/incidents/{ask.seg(incident_id)}")
    doc = Doc(
        title=f"{what}: incident {of_incident(incident)}",
        web_url=str(incident.get("web_url") or f"/incident/{incident_id}") + (f"?tab={tab}" if tab else ""),
        updated_at=incident.get("updatedAt") or None,
    )
    doc.data["incident"] = {
        "id": incident.get("id"),
        "number": incident.get("number"),
        "name": incident.get("name"),
        "status": incident.get("status") or "open",
        "severity": incident.get("severity") or None,
        "tlp": incident.get("tlp"),
    }
    doc.line(f"# {cell(what, 80)}: incident {cell(of_incident(incident), 200)}").line()
    for end, title in INCIDENT_VIEWS:
        doc.link("incident", f"incident.{end}", incident.get("id"), title)
    return doc, incident
